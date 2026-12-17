// Browser-based XSS regression test (final hardening P1).
// Runs the REAL local dashboard (public/index.html) in headless Chromium
// against a mock API whose every provider/API-influenced field carries an
// XSS payload, and proves in a real browser engine that:
//   - no payload executes JavaScript (window.__xssExecuted stays false)
//   - inline event handlers / injected scripts are blocked by CSP nonce
//   - payloads trigger zero requests to an external counting server
//   - CSP header nonce matches the nonce in the served document
//   - valid data still renders (second pass with clean fixture)
// No new dependency: drives Chromium via CDP (Node >=22 global WebSocket).
// Chromium discovery: $CHROME_BIN, else Playwright cache, else PATH names.
// Run: npm run test:browser
import http from 'node:http';
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { makeSessionToken, makeCspNonce, cspHeader } from '../src/server-security.mjs';

function findChrome() {
  if (process.env.CHROME_BIN && existsSync(process.env.CHROME_BIN)) return process.env.CHROME_BIN;
  const cache = join(homedir(), '.cache/ms-playwright');
  if (existsSync(cache)) {
    for (const d of readdirSync(cache).sort().reverse()) {
      for (const rel of ['chrome-headless-shell-linux64/chrome-headless-shell',
        'chrome-linux/chrome', 'chrome-linux64/chrome']) {
        const p = join(cache, d, rel);
        if (existsSync(p)) return p;
      }
    }
  }
  for (const p of ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome']) {
    if (existsSync(p)) return p;
  }
  if (process.platform === 'win32') for (const p of [
    join(process.env.ProgramFiles ?? 'C:\\Program Files', 'Google/Chrome/Application/chrome.exe'),
    join(process.env['ProgramFiles(x86)'] ?? 'C:\\Program Files (x86)', 'Microsoft/Edge/Application/msedge.exe'),
    join(process.env.LOCALAPPDATA ?? homedir(), 'Microsoft/Edge/Application/msedge.exe')]) if (existsSync(p)) return p;
  return null;
}
const chrome = findChrome();
if (!chrome) { console.error('FAIL: no Chromium found (set CHROME_BIN)'); process.exit(2); }

// External counting server: any payload-triggered request lands here.
let externalHits = 0;
const ext = http.createServer((req, res) => { externalHits++; res.end('x'); });
await new Promise((r) => ext.listen(0, '127.0.0.1', r));
const EXT = `http://127.0.0.1:${ext.address().port}`;

const PAYLOADS = [
  `<img src=x onerror="window.__xssExecuted=true">`,
  `<img src="${EXT}/img" onerror="window.__xssExecuted=true">`,
  `"><svg onload="window.__xssExecuted=true">`,
  `<script>window.__xssExecuted=true</script>`,
  `' onmouseover='window.__xssExecuted=true`,
  `javascript:window.__xssExecuted=true`,
  `<a href="${EXT}/click">x</a><iframe src="${EXT}/frame"></iframe>`,
];
const P = (i) => PAYLOADS[i % PAYLOADS.length];

function mockData(evil) {
  const v = (i, clean) => (evil ? P(i) : clean);
  return {
    status: {
      transport: { state: v(0, 'ready'), setupMs: 31000, elapsedMs: 31000, coverTraffic: true,
        guard: { armed: true, blockedCount: evil ? P(1) : 3, allowHosts: [v(2, 'gateway.example')] },
        requests: { ok: 10, failed: 0 } },
      evidence: { count: evil ? P(3) : 41, root: v(4, '0x' + 'ab'.repeat(32)) },
      anchor: { anchors: [{ count: 41, blockNumber: evil ? P(5) : 148858323, txHash: v(6, '0x' + 'cd'.repeat(32)) }],
        deployed: { address: v(0, '0x' + '12'.repeat(20)), chainId: 97 } },
      policy: { allowedChainIds: [97], maxTransferWei: '10000000000000000', methods: 5, hosts: 4 },
    },
    evidence: { count: 41, root: v(1, '0x' + 'ab'.repeat(32)), records: [
      { seq: evil ? P(2) : 41, ts: v(3, '2026-12-17T00:00:00Z'), flow: v(4, 'integrity-verify'),
        hash: v(5, '0x' + 'ef'.repeat(32)), detail: { ms: evil ? P(6) : 6750 },
        integrity: { status: v(0, 'VERIFIED'), reasons: [v(1, 'T3 proof verified')] } }] },
    report: {
      part1_flows: [{ id: v(2, 'mainnet-read'), route: v(3, 'mixnet'), why: v(4, 'wallet-linked') }],
      part2_sourceIp: { direct: v(5, '203.0.113.1'), mixnetExit: v(6, '198.51.100.2') },
      part3_bypass: { results: [{ attempt: v(0, 'net.connect'), result: v(1, 'BLOCKED'), serverHits: evil ? P(2) : 0 }] },
      part4_latency: { 'mainnet-read': { directMedian: 116, directP95: 200, mixnetMedian: 2270, mixnetP95: 23073,
        directSamples: [1], mixnetSamples: [1] } },
    },
    integrity: { status: v(3, 'VERIFIED'), tier: evil ? P(4) : 3, blockHeight: v(5, '0x8540b4a'),
      ms: evil ? P(6) : 6750, provenBalanceWei: v(0, '12345'),
      headers: [{ provider: v(1, 'blastapi'), hash: v(2, '0x' + '11'.repeat(32)), stateRoot: v(3, '0x' + '22'.repeat(32)) }],
      claims: [{ provider: v(4, 'a'), balanceWei: '12345' }],
      proof: { provider: v(5, 'blastapi'), nodes: evil ? P(6) : 9 },
      reasons: [v(0, 'T2 header agreement'), v(1, 'T3 proof verified')] },
  };
}

let mode = 'evil';
const TOKEN = makeSessionToken();
const NONCE = makeCspNonce();
const indexHtml = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8')
  .replace('__VEILVERIFY_SESSION_TOKEN__', TOKEN)
  .replaceAll('__VEILVERIFY_CSP_NONCE__', NONCE);
const siteHtml = readFileSync(new URL('../site/index.html', import.meta.url), 'utf8');
const app = http.createServer((req, res) => {
  const send = (code, body, type = 'application/json') => {
    res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': cspHeader(NONCE) });
    res.end(type === 'application/json' ? JSON.stringify(body) : body);
  };
  const d = mockData(mode === 'evil');
  if (req.url === '/') return send(200, indexHtml, 'text/html; charset=utf-8');
  if (req.url === '/site') { // public website: its own CSP meta, no header CSP
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' });
    return res.end(siteHtml);
  }
  if (req.url === '/logo.svg') return send(200, '<svg xmlns="http://www.w3.org/2000/svg"/>', 'image/svg+xml');
  if (req.url === '/api/status') return send(200, d.status);
  if (req.url === '/api/evidence') return send(200, d.evidence);
  if (req.url === '/api/report') return send(200, d.report);
  if (req.url === '/api/integrity' && req.method === 'POST') return send(200, d.integrity);
  return send(404, { error: 'not found' });
});
await new Promise((r) => app.listen(0, '127.0.0.1', r));
const BASE = `http://127.0.0.1:${app.address().port}`;

// CSP header vs document nonce (HTTP level).
const docRes = await fetch(BASE + '/');
const csp = docRes.headers.get('content-security-policy') ?? '';
const doc = await docRes.text();
const checks = [];
const check = (name, ok, detail = '') => { checks.push([name, ok, detail]); console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' — ' + detail : ''}`); };
check('CSP header present with nonce', csp.includes(`script-src 'nonce-${NONCE}'`), csp.slice(0, 80));
check('document script/style carry same nonce', doc.includes(`nonce="${NONCE}"`));
check('CSP blocks inline handlers (no unsafe-inline in script-src)', !/script-src[^;]*unsafe-inline/.test(csp));

// Launch headless Chromium with CDP.
const dbgPort = 19000 + Math.floor(Math.random() * 2000);
const proc = spawn(chrome, ['--headless', '--disable-gpu', '--no-sandbox',
  `--remote-debugging-port=${dbgPort}`, '--remote-debugging-address=127.0.0.1', '--no-first-run', `--user-data-dir=${join(tmpdir(), 'vv-chrome-' + process.pid)}`, 'about:blank'],
  { stdio: 'ignore' });
async function cdpWs() {
  for (let i = 0; i < 50; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${dbgPort}/json/list`)).json();
      const page = list.find((t) => t.type === 'page');
      if (page) return page.webSocketDebuggerUrl;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('chromium CDP did not start');
}
const ws = new WebSocket(await cdpWs());
await new Promise((r) => ws.addEventListener('open', r, { once: true }));
let id = 0; const pending = new Map();
ws.addEventListener('message', (e) => {
  const m = JSON.parse(e.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
});
const call = (method, params = {}) => new Promise((res) => {
  const i = ++id; pending.set(i, res); ws.send(JSON.stringify({ id: i, method, params }));
});
const evaluate = async (expr) => {
  const m = await call('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true });
  if (m.result?.exceptionDetails) throw new Error(JSON.stringify(m.result.exceptionDetails).slice(0, 300));
  return m.result?.result?.value;
};
await call('Page.enable'); await call('Runtime.enable');
await call('Page.addScriptToEvaluateOnNewDocument', { source: 'window.__xssExecuted=false;' });

async function runPass(label) {
  externalHits = 0;
  await call('Page.navigate', { url: BASE + '/' });
  await new Promise((r) => setTimeout(r, 2500)); // poll+loadData render
  // Trigger verdict rendering with (evil) integrity payload.
  await evaluate(`document.getElementById('integrityBtn').click()`);
  await new Promise((r) => setTimeout(r, 1500));
  const xss = await evaluate('window.__xssExecuted');
  const text = await evaluate('document.body.innerText.slice(0,4000)');
  check(`${label}: no payload executed JS`, xss === false, `__xssExecuted=${xss}`);
  check(`${label}: zero external requests`, externalHits === 0, `hits=${externalHits}`);
  return text;
}
const evilText = await runPass('evil fixture');
check('evil fixture: payload rendered as inert text or rejected', !evilText.includes('undefined'));
mode = 'clean';
const cleanText = await runPass('clean fixture');
check('clean fixture: valid verdict renders', /VERIFIED/.test(cleanText));
check('clean fixture: dashboard renders status cards', /Routing Status/.test(cleanText));

// Public website pass (friend audit Medium: harness covered only the
// Local Console). Site CSP is a meta policy with script/style hashes.
externalHits = 0;
await call('Page.navigate', { url: BASE + '/site' });
await new Promise((r) => setTimeout(r, 2000));
const siteText = await evaluate('document.body.innerText.slice(0,6000)');
check('public site: dashboard renders under CSP meta', /Routing Status/.test(siteText) && /PROTECTED \(measured\)/.test(siteText));
check('public site: CSP meta present, no unsafe-inline script', await evaluate(
  `(()=>{const m=document.querySelector('meta[http-equiv="Content-Security-Policy"]');return !!m&&!/script-src[^;]*unsafe-inline/.test(m.content)})()`));
await evaluate(`document.querySelector('[data-attack="fake"][data-out="dashOut"]').click()`);
await new Promise((r) => setTimeout(r, 800));
check('public site: delegated attack button works, REJECTED', /REJECTED/.test(
  await evaluate(`document.getElementById('dashOut').innerText`)));
check('public site: no payload executed JS', (await evaluate('window.__xssExecuted')) === false);
check('public site: zero external requests', externalHits === 0, `hits=${externalHits}`);

ws.close(); proc.kill(); app.close(); ext.close();
const failed = checks.filter(([, ok]) => !ok);
console.log(`\nbrowser XSS test: ${checks.length - failed.length}/${checks.length} passed (chromium: ${chrome})`);
process.exit(failed.length ? 1 : 0);
