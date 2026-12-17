// Local demo server. Browser talks only to 127.0.0.1; every external
// request is made server-side through the armed guard + Nym mixnet.
// Tunnel starts at boot (warm) with progress exposed via /api/status.
// Exit code 75 = supervisor should recycle the process (tunnel recovery).
import http from 'node:http';
import { readFileSync } from 'node:fs';
import { transport } from './transport.mjs';
import * as app from './app.mjs';
import { evidence } from './app.mjs';
import { reportMarkdown } from './report.mjs';
import { makeSessionToken, validateRequest, makeCspNonce, cspHeader } from './server-security.mjs';

const PORT = Number(process.env.PORT ?? 8787);
if (!Number.isInteger(PORT) || PORT < 0 || PORT > 65535) { console.error('invalid PORT'); process.exit(2); }
const SESSION_TOKEN = makeSessionToken();
const CSP_NONCE = makeCspNonce();
const indexHtml = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8')
  .replace('__VEILVERIFY_SESSION_TOKEN__', SESSION_TOKEN)
  .replaceAll('__VEILVERIFY_CSP_NONCE__', CSP_NONCE);
const logoSvg = readFileSync(new URL('../assets/veilverify-logo.svg', import.meta.url), 'utf8');

function send(res, code, body, type = 'application/json') {
  res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer', 'Content-Security-Policy': cspHeader(CSP_NONCE) });
  res.end(type === 'application/json' ? JSON.stringify(body) : body);
}
async function readBody(req) {
  const chunks = []; let total = 0;
  for await (const c of req) { total += c.length; if (total > 65536) { req.destroy(); throw Object.assign(new Error('body too large'), { status: 413 }); } chunks.push(c); }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); }
  catch { throw Object.assign(new Error('malformed JSON body'), { status: 400 }); }
}
let spendBusy = false;
async function handle(req, res) {
  const url = new URL(req.url, 'http://127.0.0.1');
  try {
    // Header/token/origin gate BEFORE reading body (confirm checked after parse).
    const pre = validateRequest({ method: req.method, pathname: url.pathname, headers: req.headers, body: { confirm: true }, token: SESSION_TOKEN });
    if (!pre.ok) return send(res, pre.status, { error: pre.error });
    const body = req.method === 'POST' ? await readBody(req) : {};
    if (!body || typeof body !== 'object' || Array.isArray(body)) return send(res, 400, { error: 'JSON body must be an object' });
    const verdict = validateRequest({ method: req.method, pathname: url.pathname, headers: req.headers, body, token: SESSION_TOKEN });
    if (!verdict.ok) return send(res, verdict.status, { error: verdict.error });
    if (url.pathname === '/') return send(res, 200, indexHtml, 'text/html; charset=utf-8');
    if (url.pathname === '/logo.svg') return send(res, 200, logoSvg, 'image/svg+xml');
    if (url.pathname === '/api/status') return send(res, 200, app.status());
    if (url.pathname === '/api/evidence') return send(res, 200, { count: evidence.count, root: evidence.head, records: evidence.records.slice(-50) });
    if (url.pathname === '/api/report') return send(res, 200, app.currentReport());
    if (url.pathname === '/api/report.md') return send(res, 200, reportMarkdown(app.currentReport()), 'text/markdown; charset=utf-8');
    if (req.method === 'POST') {
      if (url.pathname === '/api/flows') return send(res, 200, await app.runFlows());
      if (url.pathname === '/api/integrity') return send(res, 200, await app.runIntegrity(body.address));
      if (url.pathname === '/api/token-integrity') return send(res, 200, await app.runTokenIntegrity(body.token, body.address));
      if (url.pathname === '/api/sampling') return send(res, 200, await app.runLatencySampling(5));
      if (url.pathname === '/api/attack') return send(res, 200, await app.runAttackSimulation(body.address));
      if (url.pathname.startsWith('/api/attack/')) return send(res, 200, await app.runAttackVariant(url.pathname.split('/')[3], body.address));
      if (url.pathname === '/api/transfer' || url.pathname === '/api/anchor') { if (spendBusy) return send(res, 409, { error: 'spend action already in progress' }); spendBusy = true; try { return send(res, 200, url.pathname === '/api/transfer' ? await app.runTransfer() : await app.anchorEvidence()); } finally { spendBusy = false; } }
      if (url.pathname === '/api/anchor/reset') { if (body.confirm !== 'RESET_ANCHOR_STATE') return send(res, 400, { error: 'explicit confirm required' }); if (spendBusy) return send(res, 409, { error: 'spend action already in progress' }); spendBusy = true; try { return send(res, 200, app.resetAnchorState()); } finally { spendBusy = false; } }
      if (url.pathname === '/api/ips') return send(res, 200, await app.measureIps());
      if (url.pathname === '/api/recycle') { send(res, 200, { recycling: true }); setTimeout(() => process.exit(75), 100); return; }
      // Recovery drill (loopback only): kill tunnel, prove fail-closed, recycle.
      if (url.pathname === '/api/drill-kill') {
        const st = await transport.simulateDeath();
        let duringOutage;
        try { await app.runFlows(); duringOutage = { ok: true, note: 'UNEXPECTED: flow succeeded with dead tunnel' }; }
        catch (e) { duringOutage = { ok: false, error: String(e?.message ?? e).slice(0, 200), code: e?.code ?? null }; }
        send(res, 200, { drill: 'tunnel-death', transport: st.state, duringOutage, recyclingInMs: 300 });
        setTimeout(() => process.exit(75), 300);
        return;
      }
    }
    return send(res, 404, { error: 'not found' });
  } catch (e) {
    return send(res, e?.status ?? (/^invalid (wallet|token)/.test(String(e?.message??'')) ? 400 : 500), { error: String(e?.message ?? e).replace(/\/(?:home|Users|tmp)\/[^\s:'"]+/g, '<path>').replace(/[A-Za-z]:\\[^\s:'\"]+/g, '<path>').slice(0, 300), code: e?.code ?? null });
  }
}

const server = http.createServer(handle);
server.on('error', (e) => { console.error('server error:', e.code === 'EADDRINUSE' ? `port ${PORT} already in use` : e.message); process.exit(2); });
server.listen(PORT, '127.0.0.1', () => {
  console.log(`demo UI http://127.0.0.1:${server.address().port} (loopback only)`);
  console.log('starting Nym tunnel (warm, parallel race candidate)…');
  transport.start()
    .then((s) => console.log(`tunnel ready in ${s.setupMs}ms, coverTraffic=${s.coverTraffic}, guard armed`))
    .catch((e) => { console.error('tunnel failed:', e.message); process.exit(75); });
});
