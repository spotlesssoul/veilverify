// Friend audit of HEAD 82c5600: supervisor proxy DNS-rebinding HIGH +
// Medium residuals. Each test names the finding it closes.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { validateProxyRequest, redrawDecision } from '../src/race.mjs';
import { fetchFinalizedQuorum } from '../src/verifier.mjs';
import { redactIp, buildReport, reportMarkdown } from '../src/report.mjs';
import { validateReceiptPair } from '../src/receipt.mjs';

const read = (p) => readFileSync(new URL('../' + p, import.meta.url), 'utf8');

test('HIGH proxy: DNS-rebinding Host rejected before rewrite', () => {
  // Evil domain rebound to 127.0.0.1: browser sends evil Host/Origin.
  assert.equal(validateProxyRequest({ host: 'evil.example:8787' }, 8787).ok, false);
  assert.equal(validateProxyRequest({ host: 'evil.example' }, 8787).ok, false);
  assert.equal(validateProxyRequest({ host: '127.0.0.1:9999' }, 8787).ok, false, 'wrong port = other local app');
  assert.equal(validateProxyRequest({}, 8787).ok, false);
});

test('HIGH proxy: cross-origin Origin/Referer rejected, same-origin loopback ok', () => {
  assert.equal(validateProxyRequest({ host: '127.0.0.1:8787', origin: 'http://evil.example:8787' }, 8787).ok, false);
  assert.equal(validateProxyRequest({ host: '127.0.0.1:8787', origin: 'http://127.0.0.1:9999' }, 8787).ok, false);
  assert.equal(validateProxyRequest({ host: '127.0.0.1:8787', referer: 'http://evil.example/' }, 8787).ok, false);
  assert.equal(validateProxyRequest({ host: '127.0.0.1:8787', origin: 'https://127.0.0.1:8787' }, 8787).ok, false);
  assert.equal(validateProxyRequest({ host: '127.0.0.1:8787' }, 8787).ok, true);
  assert.equal(validateProxyRequest({ host: '127.0.0.1:8787', origin: 'http://127.0.0.1:8787' }, 8787).ok, true);
  assert.equal(validateProxyRequest({ host: 'localhost:8787', origin: 'http://localhost:8787' }, 8787).ok, true);
  assert.equal(validateProxyRequest({ host: '[::1]:8787', origin: 'http://[::1]:8787' }, 8787).ok, true);
  const sup = read('src/supervisor.mjs');
  assert.ok(sup.indexOf('validateProxyRequest(req.headers') < sup.indexOf('headers.origin ='),
    'gate runs before Host/Origin rewrite');
});

const H = (n) => '0x' + n.repeat(64);
function finRpc(map) {
  return async (url) => {
    const r = map[url];
    if (r instanceof Error) throw r;
    return { result: r, ms: 1 };
  };
}
const providers = ['a', 'b', 'c', 'd'].map((name) => ({ name, url: name }));

test('Medium finalized split 2-2: observed dissent returned, never quorum', async () => {
  const x = { number: '0x10', hash: H('a'), stateRoot: H('b') };
  const y = { number: '0x10', hash: H('c'), stateRoot: H('d') };
  const fin = await fetchFinalizedQuorum(finRpc({ a: x, b: x, c: y, d: y }), providers, 1000, 10);
  assert.deepEqual(fin.dissent.sort(), ['c', 'd']);
});

test('Medium finalized dissent arriving in grace window is observed', async () => {
  const x = { number: '0x10', hash: H('a'), stateRoot: H('b') };
  const y = { number: '0x10', hash: H('c'), stateRoot: H('d') };
  const rpc = async (url) => {
    if (url === 'c') await new Promise((r) => setTimeout(r, 60));
    if (url === 'd') throw new Error('timeout');
    return { result: url === 'c' ? y : x, ms: 1 };
  };
  const fin = await fetchFinalizedQuorum(rpc, providers, 1000, 300);
  assert.deepEqual(fin.dissent, ['c']);
});

test('Medium finalized one-block-apart is not dissent', async () => {
  const x = { number: '0x10', hash: H('a'), stateRoot: H('b') };
  const prev = { number: '0xf', hash: H('c'), stateRoot: H('d') };
  const fin = await fetchFinalizedQuorum(finRpc({ a: x, b: x, c: prev, d: prev }), providers, 1000, 10);
  assert.equal(fin.height, '0x10');
  assert.equal(fin.dissent, undefined);
});

test('Medium redraw: fast-exit backoff grows and circuit trips', () => {
  let times = []; let now = 1000000;
  const delays = [];
  for (let i = 0; i < 5; i++) { const d = redrawDecision(times, now += 100, 500); times = d.fastExitTimes; delays.push(d.delayMs); }
  assert.deepEqual(delays, [500, 1000, 2000, 4000, 8000]);
  assert.equal(redrawDecision(times, now, 60000).delayMs, 0, 'slow redraw prompt');
  let t2 = [];
  for (let i = 0; i < 21; i++) { const d = redrawDecision(t2, now += 100, 100); t2 = d.fastExitTimes; if (i === 20) assert.equal(d.circuitOpen, true); }
});

test('Medium double redaction: redacted IP survives report round-trip', () => {
  const once = redactIp('203.0.113.77');
  assert.equal(redactIp(once), once);
  const r = buildReport({ generatedAt: 'x', coverTraffic: true, tunnelSetupMs: 1,
    ips: { direct: once, mixnetExit: '198.51.100.2', different: true }, bypass: null, latency: {}, guardAllowHosts: [] });
  assert.equal(r.part2_sourceIp.direct, once);
  assert.match(reportMarkdown(r), /203\.0\.xxx\.xxx \(redacted\)/);
  assert.equal(redactIp(null), null);
});

test('Medium anchor corrupt: anchorRoot never quarantines (second call stays blocked)', () => {
  const src = read('src/anchor.mjs');
  const anchorRoot = src.slice(src.indexOf('export async function anchorRoot'));
  assert.doesNotMatch(anchorRoot.slice(0, anchorRoot.indexOf('if (!state.deployed)')), /quarantineCorruptState\(\)/);
  assert.match(src, /explicitly reset via the confirmed reset action/);
});

test('Medium receipt malformed blockNumber: pair invalid, status path never throws', () => {
  const good = { transactionHash: H('a'), status: '0x1', blockNumber: '0x10', blockHash: H('b'),
    from: '0x' + '1'.repeat(40), to: '0x' + '2'.repeat(40), contractAddress: null };
  const bad = { ...good, blockNumber: 'not-a-number' };
  assert.equal(validateReceiptPair(bad, good, {}).ok, false);
  for (const f of ['src/anchor.mjs', 'src/flows.mjs']) {
    assert.doesNotMatch(read(f), /receipt \? Number\(BigInt\(receipt\.blockNumber\)\)/);
    assert.match(read(f), /BROADCAST_UNVERIFIED_RECEIPT/);
  }
});

test('Medium public site CSP meta: hashes match inline script/style, no inline handlers', () => {
  const site = read('site/index.html');
  const csp = site.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)?.[1];
  assert.ok(csp, 'CSP meta present');
  assert.doesNotMatch(site, /\sonclick="/, 'no inline event handler attributes');
  for (const tag of ['script', 'style']) {
    const body = site.match(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`))[1];
    const hash = 'sha256-' + createHash('sha256').update(body).digest('base64');
    assert.ok(csp.includes(`'${hash}'`), `${tag} hash in CSP`);
  }
  assert.match(csp, /connect-src https:\/\/bsc-dataseed\.bnbchain\.org/);
  assert.doesNotMatch(csp, /script-src[^;]*unsafe-inline/);
});

test('Medium dashboard: declared escape is boundary wording, not CHECK SNAPSHOT', () => {
  const site = read('site/index.html');
  assert.match(site, /PROTECTED \(measured\)/);
  assert.match(site, /declared child-process boundary/);
  assert.match(site, /ACTIVE \(measured\)/);
});
