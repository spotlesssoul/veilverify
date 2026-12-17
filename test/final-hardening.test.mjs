// Final hardening regression tests (baseline 2107b50): mandatory block
// header number + mandatory proof address. Each test pins a reproduced
// optional-validation gap so it cannot silently return.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { judgeIntegrity, judgeTokenIntegrity, validateProofContext, verifyAccountProof, Status } from '../src/verifier.mjs';

const fx = JSON.parse(readFileSync(new URL('./fixtures/wbnb-proof.json', import.meta.url), 'utf8'));
const provenBalance = BigInt(fx.proof.balance).toString();
const H = (provider, extra = {}) => ({ provider, number: fx.height, hash: fx.hash, stateRoot: fx.stateRoot, ...extra });
const claims = [{ provider: 'a', balanceWei: provenBalance }, { provider: 'b', balanceWei: provenBalance }];
const judge = (headers, blockHeight = fx.height) => judgeIntegrity({
  blockHeight, headers, claims, proof: { provider: 'blastapi' },
  proven: { ok: true, balanceWei: provenBalance } });

// --- P0 header validation A-F ---
test('FH-A missing block number: headers excluded, never VERIFIED', () => {
  const noNum = (p) => { const h = H(p); delete h.number; return h; };
  const v = judge([noNum('a'), noNum('b')]);
  assert.notEqual(v.status, Status.VERIFIED);
  assert.equal(v.status, Status.UNVERIFIED);
  assert.match(v.reasons.join(' '), /insufficient independent headers \(0\/2/);
});
test('FH-B invalid block number formats rejected', () => {
  for (const bad of ['garbage', '0x', '0xzz', 123, null, '<img src=x onerror=1>', '0x0010']) {
    const v = judge([H('a', { number: bad }), H('b', { number: bad })]);
    assert.equal(v.status, Status.UNVERIFIED, `number=${bad}`);
  }
});
test('FH-C wrong block number excluded from quorum', () => {
  const wrong = '0x' + (BigInt(fx.height) + 1n).toString(16);
  const v = judge([H('a', { number: wrong }), H('b', { number: wrong })]);
  assert.equal(v.status, Status.UNVERIFIED);
});
test('FH-D mixed valid/invalid: only valid headers counted', () => {
  const noNum = H('c'); delete noNum.number;
  const v = judge([H('a'), H('b'), noNum, H('d', { number: '0x1' })]);
  assert.equal(v.status, Status.VERIFIED);
  assert.match(v.reasons.join(' '), /T2 header agreement: 2 providers/);
});
test('FH-E insufficient valid quorum after exclusion => UNVERIFIED', () => {
  const noNum = H('b'); delete noNum.number;
  const v = judge([H('a'), noNum]);
  assert.equal(v.status, Status.UNVERIFIED);
});
test('FH-F quantity normalization: case variants equal; leading zeros non-canonical rejected', () => {
  const upper = '0x' + BigInt(fx.height).toString(16).toUpperCase();
  assert.equal(judge([H('a', { number: upper }), H('b')]).status, Status.VERIFIED);
  // JSON-RPC quantities are canonical (no leading zeros) per QUANTITY_RE;
  // 0x0010-style values are rejected consistently, never silently accepted.
  assert.equal(judge([H('a', { number: '0x0010' }), H('b', { number: '0x0010' })], '0x10').status, Status.UNVERIFIED);
  assert.equal(judge([H('a', { number: '0x10' }), H('b', { number: '0x10' })], '0x10').status, Status.VERIFIED);
});
test('FH token judge also requires header number', () => {
  const noNum = (p) => { const h = H(p); delete h.number; return h; };
  const v = judgeTokenIntegrity({ blockHeight: fx.height, headers: [noNum('a'), noNum('b')],
    claims, proof: { provider: 'p' }, provenAccount: { ok: true }, provenSlot: { ok: true, provenValueWei: provenBalance } });
  assert.equal(v.status, Status.UNVERIFIED);
});

// --- P1 proof address A-F ---
const ctx = (data) => validateProofContext(data, { address: fx.address, storageKeys: [], height: fx.height });
test('FH-PA missing proof address rejected', () => {
  const d = { ...fx.proof }; delete d.address;
  assert.deepEqual(ctx(d), { ok: false, reason: 'INVALID_PROOF_ADDRESS' });
});
test('FH-PB invalid proof address rejected', () => {
  for (const bad of ['0x123', 'garbage', 42, null, '<script>1</script>']) {
    assert.equal(ctx({ ...fx.proof, address: bad }).ok, false, `address=${bad}`);
  }
});
test('FH-PC proof address mismatch rejected', () => {
  assert.deepEqual(ctx({ ...fx.proof, address: '0x' + '11'.repeat(20) }),
    { ok: false, reason: 'PROOF_ADDRESS_MISMATCH' });
});
test('FH-PD case-insensitive address match accepted', () => {
  assert.equal(ctx({ ...fx.proof, address: fx.address.toLowerCase() }).ok, true);
  assert.equal(ctx({ ...fx.proof, address: '0x' + fx.address.slice(2).toUpperCase() }).ok, true);
});
test('FH-PE valid proof context + real proof still verifies', async () => {
  assert.equal(ctx(fx.proof).ok, true);
  const v = await verifyAccountProof(fx.stateRoot, fx.address, fx.proof);
  assert.equal(v.ok, true);
  assert.equal(v.balanceWei, provenBalance);
});
test('FH-PF no silent substitution of missing address', () => {
  const d = { ...fx.proof }; delete d.address;
  const r = ctx(d);
  assert.equal(r.ok, false);
  assert.equal('address' in d, false, 'validator must not mutate/fill address');
});
