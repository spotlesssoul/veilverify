// Three real BNB flows, all RPC through the Nym mixnet (transport.rpc).
// Mainnet is read-only. Testnet transfer signs locally; the key never leaves
// this machine and is never printed. No mainnet keys/funds anywhere.
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { encodeFunctionData, decodeFunctionResult, parseAbi, keccak256 } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { transport } from './transport.mjs';
import { validateReceiptPair } from './receipt.mjs';
import { PROVIDERS, TESTNET_RPC, TESTNET_RPC2, WBNB, USDT, BURN, PANCAKE_V2_ROUTER, DATA_DIR } from './config.mjs';

const ERC20 = parseAbi(['function balanceOf(address) view returns (uint256)']);
const ROUTER = parseAbi(['function getAmountsOut(uint256 amountIn, address[] path) view returns (uint256[] amounts)']);
const MAIN_RPC = PROVIDERS[0].url; // dataseed for plain reads

export async function flowMainnetRead() {
  const t0 = Date.now();
  const bal = await transport.rpc(MAIN_RPC, 'eth_getBalance', [WBNB, 'latest']);
  const callData = encodeFunctionData({ abi: ERC20, functionName: 'balanceOf', args: [BURN] });
  const tok = await transport.rpc(MAIN_RPC, 'eth_call', [{ to: USDT, data: callData }, 'latest']);
  const usdtBurn = decodeFunctionResult({ abi: ERC20, functionName: 'balanceOf', data: tok.result });
  return {
    flow: 'mainnet-balance-token-read', route: 'mixnet', ms: Date.now() - t0,
    wbnbContractBalanceWei: BigInt(bal.result).toString(),
    usdtBalanceOfBurn: usdtBurn.toString(),
  };
}

export async function flowPancakeQuote(amountInWei = 10n ** 18n) {
  const t0 = Date.now();
  const data = encodeFunctionData({ abi: ROUTER, functionName: 'getAmountsOut', args: [amountInWei, [WBNB, USDT]] });
  const r = await transport.rpc(MAIN_RPC, 'eth_call', [{ to: PANCAKE_V2_ROUTER, data }, 'latest']);
  const amounts = decodeFunctionResult({ abi: ROUTER, functionName: 'getAmountsOut', data: r.result });
  return {
    flow: 'pancakeswap-quote', route: 'mixnet', ms: Date.now() - t0,
    amountInWei: amountInWei.toString(), amountOutUsdt: amounts[1].toString(),
    amountOutUsdtHuman: (Number(amounts[1]) / 1e18).toFixed(2),
  };
}

function loadTestnetKey() {
  if (process.env.TESTNET_PRIVATE_KEY) return process.env.TESTNET_PRIVATE_KEY;
  const candidates = [join(DATA_DIR, '.env.local')];
  for (const f of candidates) {
    if (!existsSync(f)) continue;
    const m = readFileSync(f, 'utf8').match(/(?:PRIVATE_KEY|TESTNET_PRIVATE_KEY|PK)\s*=\s*(0x[0-9a-fA-F]{64})/);
    if (m) return m[1];
  }
  return null;
}

export async function testnetWalletStatus() {
  const key = loadTestnetKey();
  if (!key) return { configured: false };
  const account = privateKeyToAccount(key);
  const bal = await transport.rpc(TESTNET_RPC, 'eth_getBalance', [account.address, 'latest']);
  return { configured: true, address: account.address, balanceWei: BigInt(bal.result).toString() };
}

/**
 * Testnet transfer: local signing, broadcast + receipt via mixnet.
 * If unfunded, returns status BLOCKED_FUNDING with the exact blocker —
 * never claims a receipt that did not happen.
 */
export async function flowTestnetTransfer(valueWei = 10n ** 14n) {
  const t0 = Date.now();
  const key = loadTestnetKey();
  if (!key) return { flow: 'testnet-transfer', route: 'mixnet', status: 'BLOCKED_NO_KEY', ms: Date.now() - t0 };
  const account = privateKeyToAccount(key);
  const bal = await transport.rpc(TESTNET_RPC, 'eth_getBalance', [account.address, 'latest']);
  const balance = BigInt(bal.result);
  const nonceR = await transport.rpc(TESTNET_RPC, 'eth_getTransactionCount', [account.address, 'pending']);
  const gasR = await transport.rpc(TESTNET_RPC, 'eth_gasPrice', []);
  const gasPrice = BigInt(gasR.result);
  const needed = valueWei + 21000n * gasPrice;
  const signed = await account.signTransaction({
    to: BURN, value: valueWei, nonce: Number(BigInt(nonceR.result)),
    gas: 21000n, gasPrice, chainId: 97, type: 'legacy',
  });
  if (balance < needed) {
    return { flow: 'testnet-transfer', route: 'mixnet', status: 'BLOCKED_FUNDING',
      address: account.address, balanceWei: balance.toString(), neededWei: needed.toString(),
      locallySigned: true, ms: Date.now() - t0,
      blocker: `send >=0.01 tBNB to ${account.address} (operator step; free faucets require mainnet balance/account/Telegram)` };
  }
  const sent = await transport.sendSignedTransaction(TESTNET_RPC, signed,
    { expected: { chainId: 97, to: BURN, valueWei: valueWei.toString(), data: '0x' } });
  const txHash = keccak256(signed);
  if (String(sent.result).toLowerCase() !== txHash.toLowerCase()) throw new Error('RPC tx hash != locally computed hash');
  let receipt = null;
  for (let i = 0; i < 30 && !receipt; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    const rc = await transport.rpc(TESTNET_RPC, 'eth_getTransactionReceipt', [txHash]);
    if (rc.result && String(rc.result.transactionHash).toLowerCase() === txHash.toLowerCase()) receipt = rc.result;
  }
  let pair = { ok: false, reason: 'no receipt yet' };
  if (receipt) {
    let cross = null; try { cross = (await transport.rpc(TESTNET_RPC2, 'eth_getTransactionReceipt', [txHash])).result; } catch {}
    pair = validateReceiptPair(receipt, cross, { txHash, from: account.address, to: BURN });
  }
  return { flow: 'testnet-transfer', route: 'mixnet',
    status: !receipt ? 'BROADCAST_NO_RECEIPT_YET' : pair.ok && receipt.status === '0x1' ? 'CONFIRMED' : pair.ok && receipt.status === '0x0' ? 'FAILED_REVERTED' : 'BROADCAST_UNVERIFIED_RECEIPT',
    receiptVerified: pair.ok, receiptReason: pair.ok ? 'two testnet providers agree' : pair.reason,
    address: account.address, txHash, blockNumber: pair.ok ? Number(BigInt(receipt.blockNumber)) : null, // malformed => BROADCAST_UNVERIFIED, never throw
    receiptStatus: receipt?.status ?? null, ms: Date.now() - t0 };
}
