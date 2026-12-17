// Cross-platform atomic file write: tmp in same dir + write-all + fsync
// (write handle; read-fd fsync is EPERM on Windows) + rename with retry
// (Windows rename-over-existing can EPERM while AV/indexer holds the file).
import { openSync, writeSync, fsyncSync, closeSync, renameSync, unlinkSync } from 'node:fs';
export function writeAllSync(fd, str) { const b = Buffer.from(str); let off = 0; while (off < b.length) off += writeSync(fd, b, off, b.length - off); }
export function renameWithRetry(from, to) {
  for (let i = 0; ; i++) {
    try { renameSync(from, to); return; }
    catch (e) { if (!['EPERM','EBUSY','EACCES'].includes(e.code) || i >= 10) throw e;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.min(1000, 50 * 2 ** i)); }
  }
}
export function atomicWriteSync(file, content) {
  const tmp = file + '.tmp-' + process.pid + '-' + Date.now() + '-' + Math.random().toString(36).slice(2, 8);
  try { const fd = openSync(tmp, 'wx'); try { writeAllSync(fd, content); fsyncSync(fd); } finally { closeSync(fd); }
    renameWithRetry(tmp, file);
  } catch (e) { try { unlinkSync(tmp); } catch {} throw e; }
}
export const stripBom = (s) => s.replace(/^\uFEFF/, '');
