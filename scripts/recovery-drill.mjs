// Tunnel recovery drill (milestone 2 hardening).
//
// Spawns the real supervisor + server, waits for the warm tunnel, runs a
// flow, kills the tunnel via the loopback drill endpoint, asserts requests
// FAIL CLOSED during the outage (no clearnet fallback), then waits for the
// supervisor to recycle the process and proves flows work again on the new
// tunnel. Writes data/recovery-drill.json with measured timings.
//
// Usage: node scripts/recovery-drill.mjs   (takes ~2-4 min: two tunnel setups)
import { fileURLToPath } from 'node:url';
import { spawn, execFile } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { DATA_DIR } from '../src/config.mjs';

const PORT = Number(process.env.DRILL_PORT ?? 8799);
const BASE = `http://127.0.0.1:${PORT}`;
const t0 = Date.now();
const log = (...a) => console.log(`[drill +${((Date.now() - t0) / 1000).toFixed(1)}s]`, ...a);

async function api(path, method = 'GET', timeoutMs = 180000) {
  const r = await fetch(BASE + path, { method, signal: AbortSignal.timeout(timeoutMs) });
  const j = await r.json().catch(() => ({}));
  return { status: r.status, body: j };
}
async function waitReady(label, deadlineMs = 300000) {
  const start = Date.now();
  while (Date.now() - start < deadlineMs) {
    try {
      const { body } = await api('/api/status', 'GET', 10000);
      if (body?.transport?.state === 'ready') {
        log(label, 'tunnel ready, setupMs=', body.transport.setupMs);
        return { setupMs: body.transport.setupMs, waitedMs: Date.now() - start };
      }
    } catch { /* server recycling / not up yet */ }
    await new Promise((r) => setTimeout(r, 3000));
  }
  throw new Error(`${label}: tunnel not ready within ${deadlineMs}ms`);
}

const child = spawn(process.execPath, [fileURLToPath(new URL('../src/supervisor.mjs', import.meta.url))],
  { stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, PORT: String(PORT) } });
child.stdout.on('data', (d) => process.stdout.write(`[server] ${d}`));
child.stderr.on('data', (d) => process.stderr.write(`[server-err] ${d}`));

const result = { drill: 'tunnel-death-recovery', startedAt: new Date().toISOString(), port: PORT };
try {
  result.firstTunnel = await waitReady('boot');
  const flows1 = await api('/api/flows', 'POST');
  result.flowBeforeKill = { http: flows1.status, mainnetReadMs: flows1.body?.mainnetRead?.ms ?? null };
  log('flow before kill ok', JSON.stringify(result.flowBeforeKill));

  const killAt = Date.now();
  const kill = await api('/api/drill-kill', 'POST');
  result.kill = kill.body;
  log('kill response', JSON.stringify(kill.body));
  if (kill.body?.duringOutage?.ok !== false) throw new Error('FAIL-CLOSED VIOLATION: flow succeeded during outage');

  // During recycle the server is briefly down; requests must error, never
  // silently succeed via clearnet (there is no clearnet path in the server).
  let outageProbe;
  try {
    const p = await api('/api/flows', 'POST', 15000);
    outageProbe = { http: p.status, body: JSON.stringify(p.body).slice(0, 200) };
  } catch (e) { outageProbe = { error: String(e?.message ?? e).slice(0, 160) }; }
  result.outageProbe = outageProbe;
  log('outage probe', JSON.stringify(outageProbe));

  result.secondTunnel = await waitReady('after-recycle');
  result.recoveryMs = Date.now() - killAt;
  const flows2 = await api('/api/flows', 'POST');
  result.flowAfterRecovery = { http: flows2.status, mainnetReadMs: flows2.body?.mainnetRead?.ms ?? null,
    quoteMs: flows2.body?.quote?.ms ?? null };
  log('flow after recovery', JSON.stringify(result.flowAfterRecovery));
  result.verdict = (flows2.status === 200 && result.flowAfterRecovery.mainnetReadMs != null)
    ? 'PASS: fail-closed during outage, supervisor recycle recovered service'
    : 'FAIL: service did not recover';
} catch (e) {
  result.verdict = `FAIL: ${String(e?.message ?? e).slice(0, 300)}`;
} finally {
  result.totalMs = Date.now() - t0;
  writeFileSync(join(DATA_DIR, 'recovery-drill.json'), JSON.stringify(result, null, 2));
  console.log(JSON.stringify(result, null, 2));
  if (process.platform === 'win32') await new Promise((r) => execFile('taskkill', ['/pid', String(child.pid), '/T', '/F'], () => r()));
  else child.kill('SIGTERM');
  await Promise.race([new Promise((r) => child.once('exit', r)), new Promise((r) => setTimeout(r, 3000))]);
  process.exit(result.verdict.startsWith('PASS') ? 0 : 1);
}
