// Guard bypass suite — judge-falsifiable, no tunnel needed.
// A local counting server proves blocked attempts never left the process
// (0 hits). Child-process escape is asserted as a DECLARED boundary:
// if it ever stops escaping, update the docs; if anything else escapes,
// this suite fails.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import dgram from 'node:dgram';
import dns from 'node:dns';
import { execFile } from 'node:child_process';
import { installGuard, armGuard, guardState } from '../src/guard.mjs';

let server, port, hits = 0;
before(async () => {
  server = http.createServer((req, res) => { hits++; res.end('ok'); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
  installGuard({ allowLoopback: false }); // strict: even loopback blocked in test
  armGuard([]);
});
after(() => server.close());

const blocked = (fn) => assert.throws(fn, /GUARD_BLOCKED/);

test('direct fetch blocked, 0 server hits', async () => {
  await assert.rejects(async () => fetch(`http://127.0.0.1:${port}/`), /GUARD_BLOCKED/);
  await assert.rejects(async () => fetch('https://bsc-dataseed.bnbchain.org/'), /GUARD_BLOCKED/);
  assert.equal(hits, 0);
});
test('http.get blocked', () => { blocked(() => http.get(`http://127.0.0.1:${port}/`)); assert.equal(hits, 0); });
test('net.connect blocked', () => { blocked(() => net.connect(port, '127.0.0.1')); assert.equal(hits, 0); });
test('new net.Socket().connect blocked (known competitor gap)', () => {
  blocked(() => new net.Socket().connect(port, '127.0.0.1')); assert.equal(hits, 0);
});
test('dns.lookup non-allowlist blocked', async () => {
  const err = await new Promise((r) => dns.lookup('bsc-dataseed.bnbchain.org', (e) => r(e)));
  assert.match(String(err?.message), /GUARD_BLOCKED/);
});
test('UDP dgram blocked', () => blocked(() => dgram.createSocket('udp4')));
test('WebSocket blocked', () => blocked(() => new WebSocket('wss://bsc-dataseed.bnbchain.org/')));
test('guard state records blocks', () => {
  assert.equal(guardState().armed, true);
  assert.ok(guardState().blockedCount >= 7);
});
test('DECLARED escape: child process is outside in-process guard', async () => {
  const beforeHits = hits;
  await new Promise((resolve) => {
    execFile(process.platform==='win32'?'curl.exe':'curl', ['--noproxy','*','-s','-m','5', `http://127.0.0.1:${port}/`], () => resolve());
  });
  // Documented boundary: this DOES escape. Product never spawns network
  // children on the product path; benchmark child is declared in registry.
  assert.equal(hits, beforeHits + 1, 'child-process escape boundary changed — update docs');
});
