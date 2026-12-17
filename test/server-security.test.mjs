// P0-2 regression: local server must reject cross-origin / tokenless
// state-changing POSTs even though it binds loopback only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeSessionToken, validateRequest } from '../src/server-security.mjs';

const token = makeSessionToken();
const base = { method: 'POST', pathname: '/api/flows', token };
const good = { host: '127.0.0.1:8787', origin: 'http://127.0.0.1:8787', 'x-veilverify-token': token };

test('same-origin UI POST with token accepted', () => {
  assert.equal(validateRequest({ ...base, headers: good }).ok, true);
});
test('cross-origin POST rejected even with token', () => {
  const r = validateRequest({ ...base, headers: { ...good, origin: 'https://evil.example' } });
  assert.equal(r.ok, false); assert.equal(r.status, 403);
});
test('no-token and wrong-token POSTs rejected', () => {
  assert.equal(validateRequest({ ...base, headers: { host: good.host, origin: good.origin } }).ok, false);
  assert.equal(validateRequest({ ...base, headers: { ...good, 'x-veilverify-token': 'x'.repeat(64) } }).ok, false);
});
test('DNS-rebinding Host rejected', () => {
  assert.equal(validateRequest({ ...base, headers: { ...good, host: 'evil.example' } }).ok, false);
  assert.equal(validateRequest({ method: 'GET', pathname: '/api/status', headers: { host: 'evil.example' }, token }).ok, false);
});
test('transfer/anchor/recycle/drill require explicit confirm', () => {
  for (const p of ['/api/transfer', '/api/anchor', '/api/recycle', '/api/drill-kill']) {
    assert.equal(validateRequest({ method: 'POST', pathname: p, headers: good, body: {}, token }).ok, false, p);
    assert.equal(validateRequest({ method: 'POST', pathname: p, headers: good, body: { confirm: true }, token }).ok, true, p);
  }
});
test('read-only GET same-origin accepted without token', () => {
  assert.equal(validateRequest({ method: 'GET', pathname: '/api/status', headers: { host: '127.0.0.1:8787' }, token }).ok, true);
});
