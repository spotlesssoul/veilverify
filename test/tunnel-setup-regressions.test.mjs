// Tunnel setup reliability regressions (2026-12-17 repeated 180s timeouts):
// IPR handshake rotation must be bounded per attempt, cover traffic stays
// ON by default, pinning is opt-in only, diagnostics are exposed.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildTunnelOpts, transport } from '../src/transport.mjs';
import {
  TUNNEL_SETUP_TIMEOUT_MS, NYM_IPR_ATTEMPT_TIMEOUT_MS,
  NYM_IPR_MAX_ATTEMPTS, NYM_CONNECT_TIMEOUT_MS, NYM_CLIENT_ID,
} from '../src/config.mjs';

test('tunnel opts bound IPR rotation within overall budget', () => {
  const opts = buildTunnelOpts(true);
  assert.equal(opts.disableCoverTraffic, false);
  assert.equal(opts.iprAttemptTimeoutMs, NYM_IPR_ATTEMPT_TIMEOUT_MS);
  assert.equal(opts.iprMaxAttempts, NYM_IPR_MAX_ATTEMPTS);
  assert.equal(opts.connectTimeoutMs, NYM_CONNECT_TIMEOUT_MS);
  // Worst-case IPR rotation fits inside the overall setup budget, so a
  // stalled candidate cannot eat the whole timeout (the observed defect).
  assert.ok(NYM_IPR_ATTEMPT_TIMEOUT_MS * NYM_IPR_MAX_ATTEMPTS <= TUNNEL_SETUP_TIMEOUT_MS,
    'IPR attempts must fit overall budget');
  assert.ok(NYM_IPR_ATTEMPT_TIMEOUT_MS <= 30000, 'per-attempt bound is fast');
  assert.ok(NYM_IPR_MAX_ATTEMPTS >= 5, 'several candidates tried');
});

test('tunnel opts: cover off only when explicitly configured; no silent pinning', () => {
  assert.equal(buildTunnelOpts(false).disableCoverTraffic, true);
  const opts = buildTunnelOpts(true);
  if (!process.env.NYM_PREFERRED_IPR) assert.ok(!('preferredIpr' in opts));
  if (!process.env.NYM_PREFERRED_GATEWAY) assert.ok(!('preferredGateway' in opts));
});

test('transport status exposes setup diagnostics, still fail-closed idle', () => {
  const s = transport.status();
  assert.equal(s.setup.overallTimeoutMs, TUNNEL_SETUP_TIMEOUT_MS);
  assert.equal(s.setup.iprMaxAttempts, NYM_IPR_MAX_ATTEMPTS);
  assert.equal(typeof s.setup.recycleCount, 'number');
});

test('tmp override pins patched version (CVE-2026-49982)', () => {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.match(pkg.overrides?.tmp ?? '', /0\.2\.7/);
  const lock = JSON.parse(readFileSync(new URL('../package-lock.json', import.meta.url), 'utf8'));
  assert.equal(lock.packages['node_modules/tmp'].version, '0.2.7');
});

test('tunnel opts: unique clientId, never smolmix shared default', () => {
  const opts = buildTunnelOpts(true);
  assert.ok(opts.clientId && opts.clientId !== 'smolmix-wasm');
  assert.equal(opts.clientId, NYM_CLIENT_ID);
  if (!process.env.NYM_CLIENT_ID) assert.match(opts.clientId, /^veilverify-[a-z0-9]+$/);
});

test('overall budget bounds gateway lottery (fast recycle, not 240s wait)', () => {
  if (!process.env.TUNNEL_SETUP_TIMEOUT_MS) assert.ok(TUNNEL_SETUP_TIMEOUT_MS <= 150000);
  const s = transport.status();
  assert.equal(s.setup.clientId, NYM_CLIENT_ID);
  assert.ok('phase' in s.setup);
});
