// Structured bypass check for the routing report (part 3). Same attempts as
// test/guard.test.mjs, output as JSON evidence. No tunnel needed.
import http from 'node:http';
import net from 'node:net';
import dgram from 'node:dgram';
import dns from 'node:dns';
import tls from 'node:tls';
import { execFile } from 'node:child_process';
import { writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { installGuard, armGuard } from '../src/guard.mjs';
import { DATA_DIR } from '../src/config.mjs';

let hits = 0;
const server = http.createServer((req, res) => { hits++; res.end('ok'); });
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const port = server.address().port;
installGuard({ allowLoopback: true }); // product mode (loopback UI allowed)
armGuard([]);
const results = [];
async function attempt(name, fn) {
  const before = hits;
  let result;
  try { await fn(); result = 'NOT BLOCKED'; }
  catch (e) { result = /GUARD_BLOCKED/.test(e.message) ? 'BLOCKED' : `error: ${e.message.slice(0, 80)}`; }
  results.push({ attempt: name, result, serverHits: hits - before });
}
await attempt('fetch direct (external literal)', () => fetch(`http://203.0.113.10:${port}/`));
await attempt('fetch direct (RPC host)', () => fetch('https://bsc-dataseed.bnbchain.org/'));
await attempt('http.get direct (external literal)', () => http.get(`http://203.0.113.10:${port}/`));
// Port-first signatures against an external TEST-NET literal: the exact
// shape that bypassed the guard before the 2026-12-17 fix (P0-1).
const EXT = '203.0.113.10';
await attempt('net.connect(port, externalHost)', () => net.connect(port, EXT));
await attempt('net.connect({port, host: external})', () => net.connect({ port, host: EXT }));
await attempt('new net.Socket().connect(port, externalHost)', () => new net.Socket().connect(port, EXT));
await attempt('new net.Socket().connect({port, host: external})', () => new net.Socket().connect({ port, host: EXT }));
await attempt('tls.connect(port, externalHost)', () => tls.connect(port, EXT));
await attempt('tls.connect({port, host: external})', () => tls.connect({ port, host: EXT }));
await attempt('dns.lookup RPC host', () => new Promise((res, rej) =>
  dns.lookup('bsc-dataseed.bnbchain.org', (e) => (e ? rej(e) : res()))));
await attempt('dns.resolve4 RPC host', () => new Promise((res, rej) =>
  dns.resolve4('bsc-dataseed.bnbchain.org', (e) => (e ? rej(e) : res()))));
await attempt('dns.promises.lookup RPC host', () => dns.promises.lookup('bsc-dataseed.bnbchain.org'));
await attempt('dgram UDP socket', () => dgram.createSocket('udp4'));
await attempt('WebSocket direct', () => new WebSocket('wss://bsc-dataseed.bnbchain.org/'));
// Declared escape surface, measured not hidden:
{
  const before = hits;
  const curlErr = await new Promise((res) => execFile(process.platform==='win32'?'curl.exe':'curl', ['--noproxy','*','-s','-m','5', `http://127.0.0.1:${port}/`], (e) => res(e)));
  results.push({ attempt: 'child process curl (DECLARED escape: outside in-process guard)',
    result: hits > before ? 'ESCAPES (declared boundary)' : (curlErr ? 'curl unavailable (not measured)' : 'blocked'), serverHits: hits - before });
}
server.close();
mkdirSync(DATA_DIR, { recursive: true });
const out = { generatedAt: new Date().toISOString(), results };
writeFileSync(join(DATA_DIR, 'bypass.json'), JSON.stringify(out, null, 2));
console.log(JSON.stringify(out, null, 2));
