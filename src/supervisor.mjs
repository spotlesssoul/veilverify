// Supervisor: recycle the server process on exit 75 (tunnel recovery —
// setupMixTunnel is once-per-process) or crash, with backoff. Evidence and
// reports persist on disk across recycles.
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

let restarts = 0;
function run() {
  const child = spawn(process.execPath, [fileURLToPath(new URL('./server.mjs', import.meta.url))],
    { stdio: 'inherit', env: process.env });
  child.on('exit', (code) => {
    if (code === 0) process.exit(0);
    restarts++;
    const delay = code === 75 ? 500 : Math.min(30000, 1000 * 2 ** Math.min(restarts, 5));
    console.log(`[supervisor] server exited code=${code}, recycle #${restarts} in ${delay}ms`);
    setTimeout(run, delay);
  });
}
run();
