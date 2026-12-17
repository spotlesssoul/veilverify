// Parallel tunnel race regressions: judge must not wait out a stalled
// gateway. Race config bounded, candidate env ephemeral+unique+bounded,
// line parsing drives winner selection, stalled candidates replaced.
import test from 'node:test';
import assert from 'node:assert/strict';
import { raceConfig, candidateEnv, parseCandidateLine, shouldReplace, raceStatus } from '../src/race.mjs';

test('race defaults: 3 candidates, 75s budget, stagger', () => {
  const cfg = raceConfig({});
  assert.equal(cfg.candidates, 3);
  assert.equal(cfg.candidateBudgetMs, 75000);
  assert.ok(cfg.staggerMs <= 5000);
  assert.equal(raceConfig({ TUNNEL_RACE_CANDIDATES: '99' }).candidates, 5);
  assert.equal(raceConfig({ TUNNEL_RACE_CANDIDATES: 'x' }).candidates, 3);
});

test('candidate env: ephemeral port, bounded setup, unique client id', () => {
  const cfg = raceConfig({});
  const a = candidateEnv({}, 0, cfg, 1);
  const b = candidateEnv({}, 1, cfg, 1);
  assert.equal(a.PORT, '0');
  assert.equal(a.TUNNEL_SETUP_TIMEOUT_MS, '75000');
  assert.equal(a.NYM_IPR_MAX_ATTEMPTS, '4'); // 4x15s fits 75s budget
  assert.notEqual(a.NYM_CLIENT_ID, b.NYM_CLIENT_ID);
  assert.match(a.NYM_CLIENT_ID, /r1c0/);
  // Operator pinning of IPR attempts respected; cover never touched.
  assert.equal(candidateEnv({ NYM_IPR_MAX_ATTEMPTS: '2' }, 0, cfg, 1).NYM_IPR_MAX_ATTEMPTS, '2');
  assert.ok(!('COVER_TRAFFIC' in a));
});

test('candidate line parsing: listening/gateway/discovery/ready/failed', () => {
  assert.deepEqual(parseCandidateLine('demo UI http://127.0.0.1:51234 (loopback only)'), { type: 'listening', port: 51234 });
  assert.deepEqual(parseCandidateLine('Websocket to "wss://gw.example:9001/" is now open!'), { type: 'gateway', host: 'gw.example:9001' });
  assert.equal(parseCandidateLine('[smolmix] no IPR specified, auto-discovering...').type, 'ipr-discovery');
  assert.deepEqual(parseCandidateLine('tunnel ready in 16000ms, coverTraffic=true, guard armed'), { type: 'ready', setupMs: 16000 });
  assert.equal(parseCandidateLine('tunnel failed: timeout').type, 'failed');
  assert.equal(parseCandidateLine('unrelated'), null);
});

test('stalled candidate replaced at budget; winner never replaced', () => {
  const cfg = raceConfig({});
  const c = { startedAt: 0, ready: false, phase: 'ipr-discovery' };
  assert.equal(shouldReplace(c, 74999, cfg), false);
  assert.equal(shouldReplace(c, 75000, cfg), true);
  // Pre-discovery stall redraws at phase deadline, not full budget.
  const stalled = { startedAt: 0, ready: false, phase: 'gateway-registered' };
  assert.equal(shouldReplace(stalled, 39999, cfg), false);
  assert.equal(shouldReplace(stalled, 40000, cfg), true);
  assert.equal(shouldReplace({ startedAt: 0, ready: true }, 999999, cfg), false);
});

test('race status honest: racing, fail-closed, no promised ETA', () => {
  const s = raceStatus({ round: 1, roundStartedAt: 0, winner: null,
    candidates: [{ index: 0, phase: 'gateway-registered', gateway: 'g:9001', startedAt: 0, ready: false }] }, 30000);
  assert.equal(s.state, 'racing');
  assert.equal(s.failClosed, true);
  assert.match(s.eta, /typically/);
  assert.equal(s.candidates[0].elapsedMs, 30000);
});
