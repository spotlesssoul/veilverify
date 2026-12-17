// Regression: port-first connect signatures in PRODUCT mode
// (allowLoopback:true). The old wrapper checked only arg[0]; a numeric
// port read as 127.0.0.1, so socket.connect(port, externalHost) bypassed
// the armed guard (reproduced 2026-12-17, friend's static audit P0-1).
// External target is a TEST-NET literal; blocked attempts throw before
// any packet leaves, loopback listener proves 0 hits.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import dns from 'node:dns';
import { installGuard, armGuard, hostsOfArgs } from '../src/guard.mjs';

const EXT = '203.0.113.10'; // TEST-NET-3, never routable
let server, port, hits = 0;
before(async () => {
  server = http.createServer((req, res) => { hits++; res.end('ok'); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  port = server.address().port;
  installGuard({ allowLoopback: true }); // product mode
  armGuard([]);
});
after(() => server.close());

const blocked = (fn) => assert.throws(fn, /GUARD_BLOCKED/);

test('hostsOfArgs normalizes every signature', () => {
  assert.deepEqual(hostsOfArgs([443, 'example.com']), ['example.com']);
  assert.deepEqual(hostsOfArgs([443]), ['127.0.0.1']);
  assert.deepEqual(hostsOfArgs([{ port: 443, host: 'example.com:443' }]), ['example.com']);
  assert.deepEqual(hostsOfArgs([{ port: 443 }]), ['127.0.0.1']);
  assert.deepEqual(hostsOfArgs(['/tmp/x.sock']), ['__non_network_socket__']);
  assert.deepEqual(hostsOfArgs([{}]), ['__unknown__']);
});

test('port-first variants blocked in product mode, 0 hits', () => {
  blocked(() => net.connect(port, EXT));
  blocked(() => net.createConnection(port, EXT));
  blocked(() => new net.Socket().connect(port, EXT)); // the reproduced bypass
  blocked(() => tls.connect(port, EXT));
  blocked(() => tls.connect(port, { host: EXT, servername: 'localhost' }));
  assert.equal(hits, 0);
});

test('options-object variants blocked, 0 hits', () => {
  blocked(() => net.connect({ port, host: EXT }));
  blocked(() => new net.Socket().connect({ port, hostname: EXT }));
  blocked(() => tls.connect({ port, host: EXT }));
  blocked(() => http.request({ host: EXT, port, path: '/' }));
  blocked(() => https.get({ hostname: EXT, path: '/' }));
  blocked(() => http.get(`http://${EXT}:${port}/`));
  blocked(() => net.connect('/tmp/veilverify-test.sock'));
  assert.equal(hits, 0);
});

test('dns variants blocked', async () => {
  const err = await new Promise((r) => dns.resolve4('example.com', (e) => r(e)));
  assert.match(String(err?.message), /GUARD_BLOCKED/);
  await assert.rejects(() => dns.promises.lookup('example.com'), /GUARD_BLOCKED/);
  await assert.rejects(() => dns.promises.resolve('example.com'), /GUARD_BLOCKED/);
});

test('loopback still allowed in product mode (local UI path)', async () => {
  const body = await new Promise((resolve, reject) => {
    http.get(`http://127.0.0.1:${port}/`, (res) => {
      let d = ''; res.on('data', (c) => { d += c; }); res.on('end', () => resolve(d));
    }).on('error', reject);
  });
  assert.equal(body, 'ok');
  assert.equal(hits, 1); // only the intentional loopback request
});
