// Audit round 2 regressions (2026-12-17): each test pins a reproduced
// finding so it cannot silently return.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import dns from 'node:dns';
import { installGuard, armGuard } from '../src/guard.mjs';
import { judgeIntegrity, judgeTokenIntegrity } from '../src/verifier.mjs';
import { checkTransfer, DEFAULT_POLICY } from '../src/policy.mjs';
import { canonical, verifyChain, hashRecord, GENESIS } from '../src/evidence.mjs';
import { validateRequest } from '../src/server-security.mjs';

const H = (p) => ({ provider: p, number: '0x1', hash: '0x' + '11'.repeat(32), stateRoot: '0x' + '22'.repeat(32) });

test('guard: custom lookup option cannot rebind loopback to external', async () => {
  installGuard({ allowLoopback: true }); armGuard([]);
  await assert.rejects(new Promise((res, rej) => {
    const s = net.connect({ host: 'localhost', port: 9, lookup: (h, o, cb) => cb(null, [{ address: '127.0.0.2', family: 4 }]) });
    s.on('connect', () => res('connected')); s.on('error', rej);
  }), /GUARD_BLOCKED/);
});

test('guard: dns.resolveTxt / promises.resolveTxt blocked when armed', async () => {
  installGuard({ allowLoopback: true }); armGuard([]);
  const err = await new Promise((res) => dns.resolveTxt('example.com', (e) => res(e)));
  assert.match(String(err?.message), /GUARD_BLOCKED/);
  await assert.rejects(dns.promises.resolveTxt('example.com'), /GUARD_BLOCKED/);
});

test('judge: zero claims + valid proof is UNVERIFIED, not VERIFIED', () => {
  const v = judgeIntegrity({ blockHeight: '0x1', headers: [H('a'), H('b')],
    claims: [{ provider: 'a', error: 'x' }], proof: { provider: 'p' }, proven: { ok: true, balanceWei: '5' } });
  assert.equal(v.status, 'UNVERIFIED');
});

test('judge: duplicate same-provider headers/claims do not make quorum', () => {
  const v = judgeIntegrity({ blockHeight: '0x1', headers: [H('a'), H('a')],
    claims: [{ provider: 'a', balanceWei: '5' }, { provider: 'a', balanceWei: '5' }],
    proof: { provider: 'p' }, proven: { ok: true, balanceWei: '5' } });
  assert.equal(v.status, 'UNVERIFIED');
});

test('judge: malformed claim/header data does not throw', () => {
  const v = judgeIntegrity({ blockHeight: '0x1',
    headers: [{ provider: 'a', hash: 1, stateRoot: 2 }, H('b')],
    claims: [{ provider: 'a', balanceWei: 'garbage' }, { provider: 'b', balanceWei: '5' }],
    proof: { provider: 'p' }, proven: { ok: true, balanceWei: '5' } });
  assert.equal(v.status, 'UNVERIFIED');
});

test('judgeToken: single claim is UNVERIFIED', () => {
  const v = judgeTokenIntegrity({ blockHeight: '0x1', headers: [H('a'), H('b')],
    claims: [{ provider: 'a', balanceWei: '5' }], proof: { provider: 'p' },
    provenAccount: { ok: true }, provenSlot: { ok: true, provenValueWei: '5' } });
  assert.equal(v.status, 'UNVERIFIED');
});

test('policy: negative/float/zero-address/calldata denied, not thrown', () => {
  const to = '0x' + '11'.repeat(20);
  assert.equal(checkTransfer(DEFAULT_POLICY, { chainId: 97, valueWei: '-1', to }).allow, false);
  assert.equal(checkTransfer(DEFAULT_POLICY, { chainId: 97, valueWei: '1.5', to }).allow, false);
  assert.equal(checkTransfer(DEFAULT_POLICY, { chainId: 97, valueWei: '1', to: '0x' + '00'.repeat(20) }).allow, false);
  assert.equal(checkTransfer(DEFAULT_POLICY, { chainId: 97, valueWei: '0', to, data: '0xa9059cbb' }).allow, false);
  assert.equal(checkTransfer(DEFAULT_POLICY, { chainId: 97, valueWei: '1', to }).allow, true);
});

test('evidence canonical: NaN/undefined/BigInt rejected (no hash collisions)', () => {
  assert.throws(() => canonical({ a: NaN }));
  assert.throws(() => canonical({ a: undefined }));
  assert.throws(() => canonical({ a: 1n }));
  const rec = { seq: 0, ts: 't', flow: 'f', prevHash: GENESIS };
  rec.hash = hashRecord(rec);
  assert.equal(verifyChain([rec]).ok, true);
  assert.equal(verifyChain([{ ...rec, flow: 'g' }]).ok, false);
});

test('server-security: cross-port loopback origin rejected', () => {
  const v = validateRequest({ method: 'POST', pathname: '/api/flows',
    headers: { host: '127.0.0.1:8787', origin: 'http://127.0.0.1:9999', 'x-veilverify-token': 't' },
    body: {}, token: 't' });
  assert.equal(v.ok, false);
  const ok = validateRequest({ method: 'POST', pathname: '/api/flows',
    headers: { host: '127.0.0.1:8787', origin: 'http://127.0.0.1:8787', 'x-veilverify-token': 't' },
    body: {}, token: 't' });
  assert.equal(ok.ok, true);
});
