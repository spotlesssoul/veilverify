// Supervisor: parallel tunnel-start race + loopback proxy.
//
// Races N candidate server processes (setupMixTunnel is once-per-
// process; gateway quality is a lottery). First tunnel-ready candidate
// wins and serves the console through this proxy on the public port;
// losers are killed. A candidate exceeding its budget is killed and
// redrawn while others keep racing. Before a winner exists the proxy
// serves an honest progress page — actions never unlock early and
// there is no clearnet fallback. Winner exit (75 = tunnel recovery,
// or crash) starts a fresh race round. Circuit breaker bounds rounds.
import http from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { raceConfig, candidateEnv, parseCandidateLine, shouldReplace, raceStatus, validateProxyRequest, redrawDecision } from './race.mjs';

const PUBLIC_PORT = Number(process.env.PORT ?? 8787);
if (!Number.isInteger(PUBLIC_PORT) || PUBLIC_PORT < 1 || PUBLIC_PORT > 65535) { console.error('invalid PORT'); process.exit(2); }
const cfg = raceConfig();
const serverPath = fileURLToPath(new URL('./server.mjs', import.meta.url));

const state = { round: 0, roundStartedAt: Date.now(), candidates: [], winner: null };
let nextIndex = 0;
const roundTimes = [];
let fastExitTimes = [];
const allChildren = new Set();
let staggerTimers = [];

function log(...a) { console.log('[race]', ...a); }

function killCandidate(c, why) {
  if (c.dead) return;
  c.dead = true;
  log(`candidate ${c.index} killed (${why}) after ${Math.round((Date.now() - c.startedAt) / 1000)}s phase=${c.phase} gateway=${c.gateway ?? '?'}`);
  try { c.child.kill('SIGTERM'); } catch { /* already gone */ }
  setTimeout(() => { try { c.child.kill('SIGKILL'); } catch {} }, 3000).unref?.();
}

function spawnCandidate(round = state.round) {
  if (round !== state.round || state.winner) return null;
  if (state.candidates.filter((c) => !c.dead).length >= cfg.candidates) return null;
  const index = nextIndex++;
  const child = spawn(process.execPath, [serverPath], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: candidateEnv(process.env, index, cfg, state.round),
  });
  const c = { index, child, round, startedAt: Date.now(), phase: 'starting', gateway: null, port: null, ready: false, dead: false };
  allChildren.add(child);
  state.candidates.push(c);
  const onLine = (line) => {
    if (!line.trim()) return;
    console.log(`[candidate ${index}] ${line}`);
    const ev = parseCandidateLine(line);
    if (!ev) return;
    if (ev.type === 'listening') c.port = ev.port;
    if (ev.type === 'gateway') { c.gateway = ev.host; c.phase = 'gateway-registered'; }
    if (ev.type === 'ipr-discovery') c.phase = 'ipr-discovery';
    if (ev.type === 'ready' && !state.winner && !c.dead) win(c, ev.setupMs);
  };
  for (const stream of [child.stdout, child.stderr]) {
    let buf = '';
    stream.setEncoding('utf8');
    stream.on('data', (d) => { buf += d; const lines = buf.split(/\r?\n/); buf = lines.pop(); lines.forEach(onLine); });
  }
  child.on('exit', (code) => {
    allChildren.delete(child);
    const wasWinner = state.winner === c;
    c.dead = true;
    state.candidates = state.candidates.filter((x) => x !== c);
    if (wasWinner) {
      state.winner = null;
      if (code === 0 || code === 2) process.exit(code);
      log(`winner exited code=${code}; starting fresh race round`);
      startRound();
    } else if (!state.winner) {
      // Redraw with backoff/circuit on fast exits: a deterministic crash
      // must not spawn-exit in a tight loop (friend audit Medium).
      const d = redrawDecision(fastExitTimes, Date.now(), Date.now() - c.startedAt);
      fastExitTimes = d.fastExitTimes;
      if (d.circuitOpen) { console.error('[race] circuit breaker: >20 fast candidate exits/5min, stopping'); process.exit(1); }
      log(`candidate ${index} exited code=${code} phase=${c.phase}; redrawing in ${d.delayMs}ms`);
      const rdRound = c.round; setTimeout(() => { if (!state.winner && rdRound === state.round) spawnCandidate(rdRound); }, d.delayMs).unref?.();
    }
  });
  return c;
}

function win(c, setupMs) {
  state.winner = c;
  c.ready = true; c.phase = 'ready';
  const totalS = ((Date.now() - state.roundStartedAt) / 1000).toFixed(1);
  log(`WINNER candidate ${c.index} gateway=${c.gateway ?? '?'} tunnel=${setupMs}ms total=${totalS}s — console live at http://127.0.0.1:${PUBLIC_PORT}`);
  for (const other of [...state.candidates]) if (other !== c) killCandidate(other, 'lost race');
  state.candidates = [c];
}

function startRound() {
  const now = Date.now();
  roundTimes.push(now);
  while (roundTimes.length && now - roundTimes[0] > 10 * 60 * 1000) roundTimes.shift();
  if (roundTimes.length > 20) { console.error('[race] circuit breaker: >20 rounds/10min, stopping'); process.exit(1); }
  state.round++;
  state.roundStartedAt = now;
  state.winner = null;
  for (const c of [...state.candidates]) killCandidate(c, 'new round');
  state.candidates = [];
  log(`round ${state.round}: racing ${cfg.candidates} candidates (budget ${cfg.candidateBudgetMs / 1000}s each, stagger ${cfg.staggerMs}ms) — first ready tunnel wins, no clearnet fallback`);
  staggerTimers.forEach(clearTimeout); staggerTimers = [];
  const r = state.round;
  for (let i = 0; i < cfg.candidates; i++) { const t = setTimeout(() => spawnCandidate(r), i * cfg.staggerMs); t.unref?.(); staggerTimers.push(t); }
}

// Replace stalled candidates while racing.
setInterval(() => {
  if (state.winner) return;
  for (const c of [...state.candidates]) {
    if (shouldReplace(c, Date.now(), cfg)) killCandidate(c, 'phase/budget deadline, redraw gateway');
  }
}, 2000).unref?.();

const progressHtml = `<!doctype html><meta charset="utf-8"><title>VeilVerify — connecting</title>
<body style="font-family:system-ui;background:#0b1220;color:#e6edf3;display:grid;place-items:center;min-height:100vh;margin:0">
<main style="max-width:560px;padding:24px">
<h1>🛡️ VeilVerify</h1>
<p><b>Connecting to the Nym mixnet…</b></p>
<p id="s">Racing parallel gateway attempts; first ready tunnel wins.</p>
<p style="color:#9fb3c8">Typically under 60s. A stalled gateway is redrawn automatically.
Fail-closed: no action unlocks before the tunnel is ready, and there is no clearnet fallback.</p>
</main><script>
async function poll(){try{const r=await fetch('/api/race-status');const j=await r.json();
if(j.state==='ready'){location.reload();return}
document.getElementById('s').textContent='Round '+j.round+' · '+Math.round(j.elapsedMs/1000)+'s elapsed · '+
j.candidates.map(c=>'#'+c.index+' '+c.phase+(c.gateway?' ('+c.gateway+')':'')).join(' · ');
}catch(e){} setTimeout(poll,1500)} poll();
</script>`;

const proxy = http.createServer((req, res) => {
  // Validate ORIGINAL Host/Origin before any rewrite (DNS-rebinding HIGH).
  const gate = validateProxyRequest(req.headers, PUBLIC_PORT);
  if (!gate.ok) {
    res.writeHead(gate.status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    return res.end(JSON.stringify({ error: gate.error }));
  }
  const url = new URL(req.url, 'http://127.0.0.1');
  if (url.pathname === '/api/race-status') {
    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
    return res.end(JSON.stringify(raceStatus(state, Date.now(), cfg)));
  }
  const winner = state.winner;
  if (!winner?.port) {
    if (url.pathname === '/' || url.pathname === '/index.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'" });
      return res.end(progressHtml);
    }
    res.writeHead(503, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    return res.end(JSON.stringify({ error: 'TRANSPORT_NOT_READY tunnel racing', race: raceStatus(state) }));
  }
  // Forward to winner; rewrite Host/Origin to winner origin so its
  // same-origin loopback security gate sees a consistent request.
  const headers = { ...req.headers, host: `127.0.0.1:${winner.port}` };
  if (headers.origin) headers.origin = `http://127.0.0.1:${winner.port}`;
  if (headers.referer) headers.referer = headers.referer.replace(/127\.0\.0\.1:\d+/, `127.0.0.1:${winner.port}`);
  const upstream = http.request({ host: '127.0.0.1', port: winner.port, path: req.url, method: req.method, headers }, (up) => {
    res.writeHead(up.statusCode, up.headers);
    up.pipe(res);
  });
  upstream.on('error', (e) => {
    if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: `console upstream unavailable: ${e.code ?? e.message}` }));
  });
  req.pipe(upstream);
});
proxy.on('error', (e) => { console.error('proxy error:', e.code === 'EADDRINUSE' ? `port ${PUBLIC_PORT} already in use` : e.message); process.exit(2); });
proxy.listen(PUBLIC_PORT, '127.0.0.1', () => {
  console.log(`demo UI http://127.0.0.1:${PUBLIC_PORT} (loopback only)`);
  startRound();
});

for (const sig of process.platform === 'win32' ? ['SIGINT', 'SIGBREAK'] : ['SIGTERM', 'SIGINT']) {
  process.on(sig, () => {
    for (const child of allChildren) { try { child.kill(sig === 'SIGBREAK' ? 'SIGTERM' : sig); } catch {} }
    setTimeout(() => process.exit(0), 500);
  });
}
