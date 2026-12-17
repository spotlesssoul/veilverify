import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verifyAccountProof, verifyStorageProof, judgeIntegrity, Status } from '../src/verifier.mjs';

const fx = JSON.parse(readFileSync(new URL('./fixtures/wbnb-proof.json', import.meta.url), 'utf8'));
const provenBalance = BigInt(fx.proof.balance).toString();

test('real WBNB proof verifies against agreed stateRoot', async () => {
  const v = await verifyAccountProof(fx.stateRoot, fx.address, fx.proof);
  assert.equal(v.ok, true);
  assert.equal(v.balanceWei, provenBalance);
});

test('storage slot 0 proof verifies against proven storageRoot', async () => {
  const v = await verifyAccountProof(fx.stateRoot, fx.address, fx.proof);
  const s = await verifyStorageProof(v.storageRoot, '0x' + '0'.repeat(64), fx.proof.storageProof[0]);
  assert.equal(s.ok, true);
});

test('tampered proof node is rejected', async () => {
  const bad = { ...fx.proof, accountProof: [...fx.proof.accountProof] };
  const nb = Buffer.from(bad.accountProof[1].slice(2), 'hex');
  nb[nb.length - 1] ^= 0xff;
  bad.accountProof[1] = '0x' + nb.toString('hex');
  const v = await verifyAccountProof(fx.stateRoot, fx.address, bad);
  assert.equal(v.ok, false);
});

test('fabricated stateRoot is rejected', async () => {
  const v = await verifyAccountProof('0x' + '11'.repeat(32), fx.address, fx.proof);
  assert.equal(v.ok, false);
});

test('empty/pruned proof is not ok', async () => {
  const v = await verifyAccountProof(fx.stateRoot, fx.address, { accountProof: null });
  assert.equal(v.ok, false);
});

const H = (provider) => ({ provider, number: fx.height, hash: fx.hash, stateRoot: fx.stateRoot });
const proven = { ok: true, balanceWei: provenBalance };

test('judge: honest claims + valid proof => VERIFIED tier3', () => {
  const v = judgeIntegrity({ blockHeight: fx.height, headers: [H('a'), H('b')],
    claims: [{ provider: 'a', balanceWei: provenBalance }, { provider: 'b', balanceWei: provenBalance }],
    proof: { provider: 'blastapi' }, proven });
  assert.equal(v.status, Status.VERIFIED);
  assert.equal(v.tier, 3);
});

test('judge: manipulated claim => REJECTED with liar named', () => {
  const fake = (BigInt(provenBalance) + 10n ** 18n).toString();
  const v = judgeIntegrity({ blockHeight: fx.height, headers: [H('a'), H('b')],
    claims: [{ provider: 'a', balanceWei: provenBalance }, { provider: 'evil', balanceWei: fake }],
    proof: { provider: 'blastapi' }, proven });
  assert.equal(v.status, Status.REJECTED);
  assert.match(v.reasons.join(' '), /evil.*MANIPULATED/);
});

test('judge: header disagreement => REJECTED', () => {
  const v = judgeIntegrity({ blockHeight: fx.height,
    headers: [H('a'), { provider: 'b', number: fx.height, hash: '0x' + '22'.repeat(32), stateRoot: '0x' + '33'.repeat(32) }],
    claims: [], proof: null, proven: null });
  assert.equal(v.status, Status.REJECTED);
});

test('judge: proof unavailable => UNVERIFIED, never VERIFIED', () => {
  const v = judgeIntegrity({ blockHeight: fx.height, headers: [H('a'), H('b')],
    claims: [{ provider: 'a', balanceWei: provenBalance }, { provider: 'b', balanceWei: provenBalance }],
    proof: { provider: 'blastapi', error: 'socket closed' }, proven: null });
  assert.equal(v.status, Status.UNVERIFIED);
});

test('judge: single header => UNVERIFIED (insufficient independence)', () => {
  const v = judgeIntegrity({ blockHeight: fx.height, headers: [H('a')],
    claims: [{ provider: 'a', balanceWei: provenBalance }], proof: { provider: 'x' }, proven });
  assert.equal(v.status, Status.UNVERIFIED);
});

test('judge: invalid proof => REJECTED', () => {
  const v = judgeIntegrity({ blockHeight: fx.height, headers: [H('a'), H('b')],
    claims: [{ provider: 'a', balanceWei: provenBalance }],
    proof: { provider: 'blastapi' }, proven: { ok: false, reason: 'MPT verification failed' } });
  assert.equal(v.status, Status.REJECTED);
});

// ---- Milestone 2: parallel fetch, timeouts, BEP-20 storage proof ----
import { verifyBalanceLive, verifyTokenBalanceLive, judgeTokenIntegrity, deriveMappingSlot } from '../src/verifier.mjs';
import { keccak256, encodeAbiParameters } from 'viem';

const tfx = JSON.parse(readFileSync(new URL('./fixtures/usdt-proof.json', import.meta.url), 'utf8'));
const tokenBalance = BigInt(tfx.proof.storageProof[0].value).toString();

test('deriveMappingSlot matches abi.encode keccak (USDT burn slot 1)', () => {
  const expected = keccak256(encodeAbiParameters(
    [{ type: 'address' }, { type: 'uint256' }], [tfx.holder, 1n]));
  assert.equal(deriveMappingSlot(tfx.holder, 1), expected);
  assert.equal(deriveMappingSlot(tfx.holder, 1), tfx.slot);
});

test('real USDT account+storage proof verifies to balanceOf value', async () => {
  const acct = await verifyAccountProof(tfx.stateRoot, tfx.token, tfx.proof);
  assert.equal(acct.ok, true);
  const slot = await verifyStorageProof(acct.storageRoot, tfx.slot, tfx.proof.storageProof[0]);
  assert.equal(slot.ok, true);
  assert.equal(slot.provenValueWei, tokenBalance);
});

test('tampered storage proof node is rejected', async () => {
  const acct = await verifyAccountProof(tfx.stateRoot, tfx.token, tfx.proof);
  const entry = { ...tfx.proof.storageProof[0], proof: [...tfx.proof.storageProof[0].proof] };
  const nb = Buffer.from(entry.proof[1].slice(2), 'hex');
  nb[nb.length - 1] ^= 0xff;
  entry.proof[1] = '0x' + nb.toString('hex');
  const slot = await verifyStorageProof(acct.storageRoot, tfx.slot, entry);
  assert.equal(slot.ok, false);
});

const TH = (provider) => ({ provider, number: tfx.height, hash: tfx.hash, stateRoot: tfx.stateRoot });
test('judgeToken: honest claims + valid slot proof => VERIFIED', () => {
  const v = judgeTokenIntegrity({ blockHeight: tfx.height, headers: [TH('a'), TH('b')],
    claims: [{ provider: 'a', balanceWei: tokenBalance }, { provider: 'b', balanceWei: tokenBalance }],
    proof: { provider: 'blastapi' }, provenAccount: { ok: true },
    provenSlot: { ok: true, provenValueWei: tokenBalance } });
  assert.equal(v.status, Status.VERIFIED);
});

test('judgeToken: manipulated balanceOf claim => REJECTED, liar named', () => {
  const fake = (BigInt(tokenBalance) + 10n ** 21n).toString();
  const v = judgeTokenIntegrity({ blockHeight: tfx.height, headers: [TH('a'), TH('b')],
    claims: [{ provider: 'a', balanceWei: tokenBalance }, { provider: 'evil', balanceWei: fake }],
    proof: { provider: 'blastapi' }, provenAccount: { ok: true },
    provenSlot: { ok: true, provenValueWei: tokenBalance } });
  assert.equal(v.status, Status.REJECTED);
  assert.match(v.reasons.join(' '), /evil.*MANIPULATED/);
});

test('judgeToken: proof unavailable => UNVERIFIED', () => {
  const v = judgeTokenIntegrity({ blockHeight: tfx.height, headers: [TH('a'), TH('b')],
    claims: [{ provider: 'a', balanceWei: tokenBalance }],
    proof: { provider: 'blastapi', error: 'socket closed' }, provenAccount: null, provenSlot: null });
  assert.equal(v.status, Status.UNVERIFIED);
});

// Fake RPC with artificial delays: serial would take sum, parallel ~max.
function fakeRpc({ delayMs = 300, slowProvider = null } = {}) {
  return async (url, method) => {
    const name = url.includes('slow') ? 'slow' : url.split('//')[1].split('.')[0];
    await new Promise((r) => setTimeout(r, name === slowProvider ? 5000 : delayMs));
    if (method === 'eth_getBlockByNumber') {
      return { result: { number: fx.height, hash: fx.hash, stateRoot: fx.stateRoot }, ms: delayMs };
    }
    if (method === 'eth_getBalance') return { result: '0x' + BigInt(provenBalance).toString(16), ms: delayMs };
    if (method === 'eth_getProof') return { result: fx.proof, ms: delayMs, bytes: 8000 };
    throw new Error('unexpected ' + method);
  };
}
const fakeProviders = ['a', 'b', 'c', 'slow'].map((n) => ({ name: n, url: `https://${n}.example` }));

test('verifyBalanceLive fetches providers in parallel, not serial', async () => {
  const t0 = Date.now();
  const v = await verifyBalanceLive({ rpcFn: fakeRpc({ delayMs: 300 }),
    providers: fakeProviders.slice(0, 3), proofProvider: fakeProviders[0], address: fx.address });
  const elapsed = Date.now() - t0;
  assert.equal(v.status, Status.VERIFIED);
  // Serial would be >= 300*(1 finalized + 3 headers + 3 claims + 1 proof) = 2400ms.
  assert.ok(elapsed < 1500, `elapsed ${elapsed}ms suggests serial fetching`);
});

test('verifyBalanceLive: slow provider times out, verdict still VERIFIED', async () => {
  const v = await verifyBalanceLive({ rpcFn: fakeRpc({ delayMs: 50, slowProvider: 'slow' }),
    providers: fakeProviders, proofProvider: fakeProviders[0], address: fx.address,
    headerTimeoutMs: 400, claimTimeoutMs: 400, proofTimeoutMs: 2000, proofRetries: 0 });
  assert.equal(v.status, Status.VERIFIED);
  assert.match(v.headers.find((h) => h.provider === 'slow').error, /TIMEOUT/);
});

test('verifyBalanceLive: proof transport error retries then succeeds', async () => {
  let proofCalls = 0;
  const base = fakeRpc({ delayMs: 10 });
  const rpcFn = async (url, method, params, opts) => {
    if (method === 'eth_getProof' && ++proofCalls === 1) throw new Error('socket closed');
    return base(url, method, params, opts);
  };
  const v = await verifyBalanceLive({ rpcFn, providers: fakeProviders.slice(0, 2),
    proofProvider: fakeProviders[0], address: fx.address, proofRetries: 1 });
  assert.equal(v.status, Status.VERIFIED);
  assert.equal(v.proof.attempts, 2);
});

test('verifyTokenBalanceLive end-to-end on fixture data (fake RPC)', async () => {
  const rpcFn = async (url, method) => {
    if (method === 'eth_getBlockByNumber') return { result: { number: tfx.height, hash: tfx.hash, stateRoot: tfx.stateRoot }, ms: 5 };
    if (method === 'eth_call') return { result: '0x' + BigInt(tokenBalance).toString(16).padStart(64, '0'), ms: 5 };
    if (method === 'eth_getProof') return { result: tfx.proof, ms: 5, bytes: 9000 };
    throw new Error('unexpected ' + method);
  };
  const v = await verifyTokenBalanceLive({ rpcFn, providers: fakeProviders.slice(0, 3),
    proofProvider: fakeProviders[0], token: tfx.token, holder: tfx.holder, slotIndex: 1,
    encodeBalanceOf: () => '0x70a08231', decodeBalanceOf: (d) => BigInt(d) });
  assert.equal(v.status, Status.VERIFIED);
  assert.equal(v.provenBalanceWei, tokenBalance);
});

test('verifyBalanceLive: quorum cuts off slow provider instead of waiting', async () => {
  const t0 = Date.now();
  const v = await verifyBalanceLive({ rpcFn: fakeRpc({ delayMs: 50, slowProvider: 'slow' }),
    providers: fakeProviders, proofProvider: fakeProviders[0], address: fx.address,
    headerTimeoutMs: 10000, claimTimeoutMs: 10000, proofTimeoutMs: 2000, proofRetries: 0 });
  const elapsed = Date.now() - t0;
  assert.equal(v.status, Status.VERIFIED);
  assert.ok(elapsed < 4000, `elapsed ${elapsed}ms — quorum did not cut off slow provider`);
  assert.match(v.headers.find((h) => h.provider === 'slow').error, /excluded: exceeded quorum window/);
});
