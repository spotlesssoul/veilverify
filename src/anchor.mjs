// BSC testnet anchoring of evidence roots. Deploy/anchor only when the
// testnet wallet is funded; otherwise reports BLOCKED_FUNDING honestly.
// All RPC via mixnet, signing local, root+count only onchain.
import { readFileSync, existsSync } from 'node:fs';
import { atomicWriteSync, renameWithRetry, stripBom } from './atomic.mjs';
import { join } from 'node:path';
import { encodeFunctionData, decodeFunctionResult, keccak256, getContractAddress } from 'viem';
import { validateReceiptPair } from './receipt.mjs';
import { privateKeyToAccount } from 'viem/accounts';
import { transport } from './transport.mjs';
import { TESTNET_RPC, TESTNET_RPC2, DATA_DIR } from './config.mjs';

const artifact = JSON.parse(readFileSync(new URL('../contracts/EvidenceAnchor.json', import.meta.url), 'utf8'));
const stateFile = join(DATA_DIR, 'anchor-state.json');

function loadKey() {
  if (process.env.TESTNET_PRIVATE_KEY) return process.env.TESTNET_PRIVATE_KEY;
  for (const f of [join(DATA_DIR, '.env.local')]) {
    if (!existsSync(f)) continue;
    const m = readFileSync(f, 'utf8').match(/(?:PRIVATE_KEY|TESTNET_PRIVATE_KEY|PK)\s*=\s*(0x[0-9a-fA-F]{64})/);
    if (m) return m[1];
  }
  return null;
}
const ADDR = /^0x[0-9a-fA-F]{40}$/, HASH = /^0x[0-9a-fA-F]{64}$/;
function validState(st) {
  if (!st || typeof st !== 'object' || Array.isArray(st) || !Array.isArray(st.anchors)) return false;
  if (st.deployed !== null && st.deployed !== undefined && (!st.deployed || typeof st.deployed !== 'object' || !ADDR.test(st.deployed.address ?? ''))) return false;
  for (const a of st.anchors) {
    if (!a || !HASH.test(a.root ?? '') || !Number.isInteger(a.count) || a.count < 0 || !(a.anchorer === undefined || a.anchorer === null || ADDR.test(a.anchorer)) // legacy anchors predate anchorer field
      || !HASH.test(a.txHash ?? '') || !(a.blockNumber === null || Number.isInteger(a.blockNumber))) return false;
  }
  return true;
}
export function anchorState() {
  try { const st = existsSync(stateFile) ? JSON.parse(stripBom(readFileSync(stateFile, 'utf8'))) : { deployed: null, anchors: [] };
    if (!validState(st)) throw new Error('anchor-state shape invalid');
    return st; }
  catch { return { deployed: null, anchors: [], corrupt: true }; }
}
function saveState(state) { atomicWriteSync(stateFile, JSON.stringify(state, null, 2)); }
export function resetCorruptAnchorState() {
  const st = anchorState();
  if (!st.corrupt) return { status: 'NOT_CORRUPT' };
  const q = quarantineCorruptState();
  if (!q) return { status: 'BLOCKED_QUARANTINE_FAILED' };
  saveState({ deployed: null, anchors: [] });
  return { status: 'RESET', quarantined: q.split(/[\\/]/).pop() };
}
function quarantineCorruptState() {
  const q = stateFile + '.corrupt-' + Date.now() + '-' + Math.random().toString(36).slice(2,8);
  try { renameWithRetry(stateFile, q); } catch { return null; }
  return q;
}
async function sendTx(account, tx) {
  const nonce = Number(BigInt((await transport.rpc(TESTNET_RPC, 'eth_getTransactionCount', [account.address, 'pending'])).result));
  const gasPrice = BigInt((await transport.rpc(TESTNET_RPC, 'eth_gasPrice', [])).result);
  const signed = await account.signTransaction({ ...tx, nonce, gasPrice, chainId: 97, type: 'legacy' });
  const expected = tx.to
    ? { chainId: 97, to: tx.to, valueWei: (tx.value ?? 0n).toString(), data: tx.data ?? '0x', allowedContract: tx.to }
    : { chainId: 97, valueWei: '0', data: tx.data, contractCreation: true };
  const localHash = keccak256(signed);
  const hash = (await transport.sendSignedTransaction(TESTNET_RPC, signed, { expected })).result;
  if (String(hash).toLowerCase() !== localHash.toLowerCase()) throw new Error('RPC returned tx hash != locally computed hash; refusing to trust receipt');
  let receipt = null;
  for (let i = 0; i < 30 && !receipt; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    receipt = (await transport.rpc(TESTNET_RPC, 'eth_getTransactionReceipt', [hash])).result;
  }
  let cross = null, crossError = null;
  if (receipt) {
    try { cross = (await transport.rpc(TESTNET_RPC2, 'eth_getTransactionReceipt', [hash])).result; }
    catch (e) { crossError = String(e.message).slice(0, 160); }
  }
  const expectedAddr = tx.to ? null : getContractAddress({ from: account.address, nonce: BigInt(nonce) });
  const pair = receipt ? validateReceiptPair(receipt, cross,
    { txHash: localHash, from: account.address, to: tx.to ?? null, contractAddress: expectedAddr }) : { ok: false, reason: 'no receipt yet' };
  return { hash: localHash, receipt, receiptVerified: pair.ok, receiptReason: pair.ok ? 'two testnet providers agree' : (crossError ?? pair.reason), expectedContractAddress: expectedAddr };
}

export async function anchorRoot(rootHex, count) {
  const key = loadKey();
  if (!key) return { status: 'BLOCKED_NO_KEY' };
  const account = privateKeyToAccount(key);
  const balance = BigInt((await transport.rpc(TESTNET_RPC, 'eth_getBalance', [account.address, 'latest'])).result);
  if (balance === 0n) return { status: 'BLOCKED_FUNDING', address: account.address,
    blocker: `send >=0.01 tBNB to ${account.address}` };
  const state = anchorState();
  if (state.corrupt) { // never overwrite/quarantine here: a second call
    // must stay blocked until the operator explicitly resets (friend
    // audit Medium — quarantining on first call made the next call
    // silently start fresh and deploy a new contract).
    return { status: 'BLOCKED_CORRUPT_STATE', recoveredFromCorrupt: null,
      blocker: 'anchor-state.json is corrupt; restore it or explicitly reset via the confirmed reset action before anchoring' };
  }
  if (!state.deployed) {
    const dep = await sendTx(account, { data: artifact.bytecode, gas: 600000n });
    if (!dep.receipt || dep.receipt.status !== '0x1') return { status: 'DEPLOY_FAILED', txHash: dep.hash };
    if (!dep.receiptVerified) return { status: 'DEPLOY_UNVERIFIED_RECEIPT', txHash: dep.hash, reason: dep.receiptReason,
      note: 'deployment not saved until two testnet providers agree; verify on BscScan before retrying' };
    const code = (await transport.rpc(TESTNET_RPC2, 'eth_getCode', [dep.expectedContractAddress, 'latest'])).result;
    if (!code || code === '0x') return { status: 'DEPLOY_UNVERIFIED_RECEIPT', txHash: dep.hash, reason: 'no code at CREATE-derived address on cross-check provider' };
    state.deployed = { address: dep.expectedContractAddress, txHash: dep.hash, chainId: 97 };
    saveState(state);
  }
  const root = rootHex.startsWith('0x') ? rootHex : '0x' + rootHex;
  const data = encodeFunctionData({ abi: artifact.abi, functionName: 'anchor', args: [root, BigInt(count)] });
  const sent = await sendTx(account, { to: state.deployed.address, data, gas: 120000n });
  const status = !sent.receipt ? 'BROADCAST_NO_RECEIPT_YET' : sent.receiptVerified && sent.receipt.status === '0x1' ? 'ANCHORED' : sent.receiptVerified && sent.receipt.status === '0x0' ? 'FAILED_REVERTED' : 'BROADCAST_UNVERIFIED_RECEIPT';
  const entry = { root, count, anchorer: account.address, txHash: sent.hash, blockNumber: sent.receiptVerified ? Number(BigInt(sent.receipt.blockNumber)) : null, // malformed receipt => null + BROADCAST_UNVERIFIED, never throw post-broadcast
    contract: state.deployed.address, ts: new Date().toISOString(), status };
  if (status === 'ANCHORED') state.anchors.push(entry);
  saveState(state);
  return { status, receiptVerified: sent.receiptVerified, receiptReason: sent.receiptReason, ...entry };
}

export async function checkAnchored(rootHex) {
  const state = anchorState();
  if (!state.deployed) return { deployed: false };
  const root = rootHex.startsWith('0x') ? rootHex : '0x' + rootHex;
  const data = encodeFunctionData({ abi: artifact.abi, functionName: 'getAnchor', args: [root] });
  const r = await transport.rpc(TESTNET_RPC, 'eth_call', [{ to: state.deployed.address, data }, 'latest']);
  let crossAgree = false;
  try { const r2 = await transport.rpc(TESTNET_RPC2, 'eth_call', [{ to: state.deployed.address, data }, 'latest']);
    crossAgree = String(r2.result).toLowerCase() === String(r.result).toLowerCase(); } catch {}
  const [anchorer, count, ts] = decodeFunctionResult({ abi: artifact.abi, functionName: 'getAnchor', data: r.result });
  const local = state.anchors.find((a) => a.root.toLowerCase() === root.toLowerCase());
  // Anyone can anchor any root on this contract; a bare isAnchored=true
  // proves nothing about WHO anchored it. Verified only if anchorer and
  // count match our local record.
  const verified = crossAgree && !!local && Number(count) === local.count
    && !!local.anchorer && anchorer.toLowerCase() === local.anchorer.toLowerCase();
  return { deployed: true, contract: state.deployed.address, anchored: Number(ts) !== 0,
    anchorer, count: Number(count), verified,
    crossProviderAgree: crossAgree, note: verified ? 'anchorer+count match local record; two providers agree' : 'not verified: anchorer/count mismatch or providers disagree' };
}
