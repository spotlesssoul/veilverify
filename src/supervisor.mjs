// Supervisor: recycle the server process on exit 75 (tunnel recovery —
// setupMixTunnel is once-per-process) or crash, with backoff. Evidence and
// reports persist on disk across recycles.
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

let restarts = 0; let child = null; const restartTimes = [];
function run() {
  child = spawn(process.execPath, [fileURLToPath(new URL('./server.mjs', import.meta.url))],
    { stdio: 'inherit', env: { ...process.env, VV_RECYCLE_COUNT: String(restarts) } });
  child.on('exit', (code) => {
    if (code === 0 || code === 2) process.exit(code);
    const now = Date.now(); restartTimes.push(now);
    while (restartTimes.length && now - restartTimes[0] > 10 * 60 * 1000) restartTimes.shift();
    if (restartTimes.length > 20) { console.error('[supervisor] circuit breaker: >20 recycles/10min, stopping'); process.exit(1); }
    restarts++;
    // Tunnel recycle: brief pause growing with consecutive recycles so a
    // dead gateway/IPR selection is not hammered in a tight loop, while
    // the first recovery (drill) stays fast.
    const delay = code === 75 ? Math.min(15000, 500 * 2 ** Math.min(restarts - 1, 5)) : Math.min(30000, 1000 * 2 ** Math.min(restarts, 5));
    console.log(`[supervisor] server exited code=${code}, recycle #${restarts} in ${delay}ms`);
    setTimeout(run, delay);
  });
}
run();

for (const sig of process.platform === 'win32' ? ['SIGINT','SIGBREAK'] : ['SIGTERM','SIGINT']) process.on(sig, () => { try { child?.kill(sig); } catch {} setTimeout(() => process.exit(0), 500); });
