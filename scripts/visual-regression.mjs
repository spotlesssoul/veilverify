// Visual regression harness (browser re-audit 2458d15).
// Serves the REAL public site (site/index.html) and Local Console
// (public/index.html, mock APIs) in headless Chromium via CDP and checks:
//  - sidebar Protected card is never clipped: at short viewports the sidebar
//    must scroll so the whole card (incl. version line) is reachable
//  - clearing the session removes verdict bars entirely (no empty amber
//    .atkout bars), and they stay gone after reload
//  - no horizontal page overflow and no clipped sidebar children at
//    desktop / laptop / tablet / mobile sizes, on every page
// Run: node scripts/visual-regression.mjs   (CHROME_BIN overrides discovery)
import http from 'node:http';
import { readFileSync, existsSync, readdirSync, writeFileSync, mkdirSync } from 'node:fs';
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

const TOKEN = makeSessionToken();
const NONCE = makeCspNonce();
const siteHtml = readFileSync(new URL('../site/index.html', import.meta.url), 'utf8');
const localHtml = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8')
  .replace('__VEILVERIFY_SESSION_TOKEN__', TOKEN)
  .replaceAll('__VEILVERIFY_CSP_NONCE__', NONCE);
const logo = readFileSync(new URL('../site/logo.svg', import.meta.url), 'utf8');

const mock = {
  status: {
    transport: { state: 'ready', setupMs: 31000, elapsedMs: 31000, coverTraffic: true,
      guard: { armed: true, blockedCount: 3, allowHosts: ['gateway.example'] },
      requests: { ok: 10, failed: 0 } },
    evidence: { count: 41, root: '0x' + 'ab'.repeat(32) },
    anchor: { anchors: [{ count: 34, blockNumber: 148858323, txHash: '0x' + 'cd'.repeat(32) }],
      deployed: { address: '0x' + '12'.repeat(20), chainId: 97 } },
    policy: { allowedChainIds: [97], maxTransferWei: '10000000000000000', methods: 5, hosts: 4 },
  },
  evidence: { count: 41, root: '0x' + 'ab'.repeat(32), records: [
    { seq: 40, ts: '2026-12-17T00:00:00Z', flow: 'integrity-verify',
      hash: '0x' + 'ef'.repeat(32), detail: { ms: 6750 },
      integrity: { status: 'VERIFIED', reasons: ['T3 proof verified'] } }] },
  report: {
    part1_flows: [{ id: 'mainnet-read', route: 'mixnet', why: 'wallet-linked' }],
    part2_sourceIp: { direct: '203.0.113.1', mixnetExit: '198.51.100.2' },
    part3_bypass: { results: [{ attempt: 'net.connect', result: 'BLOCKED', serverHits: 0 }] },
    part4_latency: { 'mainnet-read': { directMedian: 116, directP95: 200, mixnetMedian: 2270,
      mixnetP95: 23073, directSamples: [1], mixnetSamples: [1] } },
  },
};
const app = http.createServer((req, res) => {
  const send = (code, body, type = 'application/json', csp = true) => {
    // CSP nonce header only for the Local Console (it carries the nonce);
    // the public site is served as in production (no nonce CSP), otherwise
    // its inline <style>/<script> would be blocked and geometry meaningless.
    res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store',
      ...(csp ? { 'Content-Security-Policy': cspHeader(NONCE) } : {}) });
    res.end(type === 'application/json' ? JSON.stringify(body) : body);
  };
  if (req.url === '/site' || req.url.startsWith('/site#')) return send(200, siteHtml, 'text/html; charset=utf-8', false);
  if (req.url === '/' || req.url.startsWith('/#')) return send(200, localHtml, 'text/html; charset=utf-8');
  if (req.url === '/logo.svg') return send(200, logo, 'image/svg+xml');
  if (req.url === '/api/status') return send(200, mock.status);
  if (req.url === '/api/evidence') return send(200, mock.evidence);
  if (req.url === '/api/report') return send(200, mock.report);
  return send(404, { error: 'not found' });
});
await new Promise((r) => app.listen(0, '127.0.0.1', r));
const BASE = `http://127.0.0.1:${app.address().port}`;

const checks = [];
const check = (name, ok, detail = '') => {
  checks.push([name, ok]);
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ' — ' + detail : ''}`);
};

const dbgPort = 19000 + Math.floor(Math.random() * 2000);
const proc = spawn(chrome, ['--headless', '--disable-gpu', '--no-sandbox', '--hide-scrollbars=false',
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
  if (m.result?.exceptionDetails) throw new Error(JSON.stringify(m.result.exceptionDetails).slice(0, 400));
  return m.result?.result?.value;
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
await call('Page.enable'); await call('Runtime.enable');

async function setViewport(w, h) {
  await call('Emulation.setDeviceMetricsOverride',
    { width: w, height: h, deviceScaleFactor: 1, mobile: w < 760 });
}
async function goto(url) {
  await call('Page.navigate', { url });
  await sleep(1600);
}
const shotDir = process.env.VISUAL_SHOT_DIR;
async function shot(name) {
  if (!shotDir) return;
  mkdirSync(shotDir, { recursive: true });
  const m = await call('Page.captureScreenshot', { format: 'png' });
  writeFileSync(join(shotDir, name + '.png'), Buffer.from(m.result.data, 'base64'));
}

// Geometry probe shared by both interfaces.
const probeExpr = `(() => {
  const side = document.querySelector('.side');
  const prot = document.querySelector('.protected');
  const ver = document.querySelector('.ver');
  const before = prot.getBoundingClientRect();
  const clippedChildren = [...side.children].filter(el =>
    el.scrollHeight > el.clientHeight + 1 && getComputedStyle(el).overflowY === 'hidden'
    && el !== prot).map(el => el.className);
  // Text clipping (decorative svg overflow does not count): heading/body
  // must lie fully inside the card box.
  const pr = prot.getBoundingClientRect();
  const protClipped = [...prot.querySelectorAll('h3,p')].some((el) => {
    const r = el.getBoundingClientRect();
    return r.bottom > pr.bottom + 1 || r.top < pr.top - 1;
  });
  // Scroll the sidebar as far as it goes; card + version must be reachable.
  side.scrollTop = side.scrollHeight;
  const after = prot.getBoundingClientRect();
  const verR = ver ? ver.getBoundingClientRect() : null;
  const reachable = after.bottom <= innerHeight + 1 && after.top >= -1
    && (!verR || verR.bottom <= innerHeight + 1);
  side.scrollTop = 0;
  return {
    innerW: innerWidth, innerH: innerHeight,
    docOverflowX: document.documentElement.scrollWidth > innerWidth + 1,
    sideScrollH: side.scrollHeight, sideClientH: side.clientHeight,
    sideOverflowY: getComputedStyle(side).overflowY,
    protTop: Math.round(before.top), protBottom: Math.round(before.bottom),
    protClipped, clippedChildren, reachable,
    emptyBars: [...document.querySelectorAll('.atkout')].filter(el =>
      !el.textContent.trim() && el.getClientRects().length &&
      getComputedStyle(el).display !== 'none').map(el => el.id),
  };
})()`;

// 1528x702 / 1273x585 ~= 1910x877 at 125% / 150% browser zoom.
const SIZES = [[1910, 877], [1528, 702], [1273, 585], [1366, 768], [1024, 600], [800, 600], [390, 844]];
for (const [label, path] of [['site', '/site'], ['local', '/']]) {
  for (const [w, h] of SIZES) {
    await setViewport(w, h);
    await goto(BASE + path);
    const p = await evaluate(probeExpr);
    check(`${label} ${w}x${h}: no horizontal overflow`, !p.docOverflowX);
    check(`${label} ${w}x${h}: Protected card not clipped`,
      !p.protClipped && p.clippedChildren.length === 0,
      `prot ${p.protTop}..${p.protBottom} sideScroll ${p.sideScrollH}/${p.sideClientH} overflowY=${p.sideOverflowY}`);
    check(`${label} ${w}x${h}: Protected card + version reachable (scroll if needed)`,
      p.reachable, `prot ${p.protTop}..${p.protBottom} vh=${p.innerH}`);
    check(`${label} ${w}x${h}: no empty verdict bars on load`, p.emptyBars.length === 0,
      p.emptyBars.join(','));
    if (w === 1910) await shot(`${label}-1910x877`);
  }
}

// Every page at the reported size: no overflow, no empty bars.
await setViewport(1910, 877);
for (const [label, path] of [['site', '/site'], ['local', '/']]) {
  await goto(BASE + path);
  for (const view of ['dashboard', 'routing', 'integrity', 'evidence', 'attack']) {
    await evaluate(`document.querySelector('#nav button[data-v="${view}"]').click()`);
    await sleep(250);
    const p = await evaluate(probeExpr);
    check(`${label} page ${view}: no overflow / empty bars`,
      !p.docOverflowX && p.emptyBars.length === 0, p.emptyBars.join(','));
  }
}

// Clear-session flow (site): run a fixture verdict, clear, bars must vanish
// and stay vanished after reload; inputs emptied.
await goto(BASE + '/site');
await evaluate(`document.querySelector('#nav button[data-v="attack"]').click()`);
await sleep(200);
await evaluate(`document.querySelector('#view-attack .fixtureActBtn').click()`);
await sleep(400);
const shown = await evaluate(`(() => { const el = document.getElementById('atkOut');
  return { text: el.textContent.slice(0, 40), display: getComputedStyle(el).display }; })()`);
check('site: fixture verdict shows before clear', shown.display !== 'none' && /REJECTED/.test(shown.text), shown.text);
await evaluate(`document.getElementById('pubWalletAtk').value = '0x' + '11'.repeat(20);
  document.getElementById('pubWalletAtk').dispatchEvent(new Event('input', { bubbles: true }))`);
await evaluate(`document.getElementById('guestBtn').click()`);
await sleep(150);
await evaluate(`document.getElementById('gmClear').click()`);
await sleep(300);
let p = await evaluate(probeExpr);
const cleared = await evaluate(`(() => ({
  inputs: ['pubWallet', 'pubToken', 'pubWalletAtk'].map(i => document.getElementById(i)?.value),
  bars: ['pubOut', 'pubAtkOut', 'dashOut', 'atkOut'].map(i => {
    const el = document.getElementById(i);
    return el ? getComputedStyle(el).display + ':' + el.textContent.trim().length : 'missing';
  }),
}))()`);
check('site: clear removes verdict bars (no empty amber bars)',
  p.emptyBars.length === 0 && cleared.bars.every((b) => b.startsWith('none')),
  cleared.bars.join(' '));
check('site: clear empties inputs', cleared.inputs.every((v) => v === ''), JSON.stringify(cleared.inputs));
await shot('site-after-clear');
await goto(BASE + '/site#attack-simulation');
p = await evaluate(probeExpr);
check('site: no empty verdict bars after clear + reload', p.emptyBars.length === 0, p.emptyBars.join(','));

// Clear-session flow (local console).
await goto(BASE + '/');
await evaluate(`(() => { const d = document.getElementById('dashOut');
  if (d) { d.className = 'atkout rejected'; d.style.display = 'block'; d.innerHTML = '<b>REJECTED</b> probe'; } })()`);
await evaluate(`document.getElementById('guestBtn').click()`);
await sleep(150);
await evaluate(`document.getElementById('gmClear').click()`);
await sleep(600);
p = await evaluate(probeExpr);
check('local: clear removes verdict bars (no empty amber bars)', p.emptyBars.length === 0, p.emptyBars.join(','));
await goto(BASE + '/');
p = await evaluate(probeExpr);
check('local: no empty verdict bars after clear + reload', p.emptyBars.length === 0, p.emptyBars.join(','));
await shot('local-1910x877');

// Modal + guest menu must fit the viewport at desktop and mobile sizes.
for (const [label, path] of [['site', '/site'], ['local', '/']]) {
  for (const [w, h] of [[1910, 877], [390, 844]]) {
    await setViewport(w, h);
    await goto(BASE + path);
    await evaluate(`document.getElementById('guestBtn').click()`);
    await sleep(200);
    let r = await evaluate(`(() => { const m = document.getElementById('guestMenu');
      const b = m.getBoundingClientRect();
      return { vis: !m.classList.contains('hidden'), left: b.left, right: b.right, bottom: b.bottom }; })()`);
    check(`${label} ${w}x${h}: guest menu inside viewport`,
      r.vis && r.left >= 0 && r.right <= w + 1 && r.bottom <= h + 1, JSON.stringify(r));
    await evaluate(`document.getElementById('gmPrivacy').click()`);
    await sleep(200);
    r = await evaluate(`(() => { const m = document.querySelector('#privacyModal .box');
      const b = m.getBoundingClientRect();
      return { left: b.left, right: b.right, top: b.top, bottom: b.bottom,
        scrollable: m.scrollHeight <= m.clientHeight + 1 || getComputedStyle(m).overflowY === 'auto' }; })()`);
    check(`${label} ${w}x${h}: privacy modal inside viewport + scrollable`,
      r.left >= 0 && r.right <= w + 1 && r.top >= 0 && r.bottom <= h + 1 && r.scrollable,
      JSON.stringify(r));
    await evaluate(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))`);
    await sleep(150);
    const closed = await evaluate(`document.getElementById('privacyModal').classList.contains('hidden')`);
    check(`${label} ${w}x${h}: Escape closes modal`, closed === true);
  }
}

ws.close(); proc.kill(); app.close();
const failed = checks.filter(([, ok]) => !ok);
console.log(`\nvisual regression: ${checks.length - failed.length}/${checks.length} passed (chromium: ${chrome})`);
process.exit(failed.length ? 1 : 0);
