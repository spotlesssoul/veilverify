// Evidence hash-chain.
//
// Each record commits to the previous record's hash. Anchoring the head
// root on BSC testnet proves the log was not modified AFTER anchoring.
// It does NOT prove a request traversed Nym, and does NOT prove a gateway
// answered honestly — those claims need the verifier / routing report.
// Only the root (bytes32) + record count ever go onchain: never wallet
// addresses, RPC payloads, or other sensitive data.
import { createHash } from 'node:crypto';
import { appendFileSync, copyFileSync, existsSync, mkdirSync, openSync, fsyncSync, closeSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { DATA_DIR } from './config.mjs';

export const GENESIS = '0'.repeat(64);
export function sha256hex(s) { return createHash('sha256').update(s).digest('hex'); }

/** Canonical JSON: sorted keys, no whitespace. Deterministic across runs. */
export function canonical(obj) {
  if (obj === null) return 'null';
  const t = typeof obj;
  if (t === 'number') { if (!Number.isFinite(obj)) throw new Error('canonical: non-finite number'); return JSON.stringify(obj); }
  if (t === 'string' || t === 'boolean') return JSON.stringify(obj);
  if (t !== 'object') throw new Error(`canonical: unsupported type ${t}`);
  if (Array.isArray(obj)) return '[' + obj.map(canonical).join(',') + ']';
  return '{' + Object.keys(obj).sort().map((k) => JSON.stringify(k) + ':' + canonical(obj[k])).join(',') + '}';
}

export function hashRecord(rec) {
  const { hash, ...body } = rec;
  return sha256hex(canonical(body));
}

export class EvidenceChain {
  constructor(file = join(DATA_DIR, 'evidence.jsonl')) {
    this.file = file;
    mkdirSync(DATA_DIR, { recursive: true });
    this.records = [];
    if (existsSync(file)) {
      const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean);
      const parsed = [];
      for (const l of lines) { try { parsed.push(JSON.parse(l)); } catch { break; } }
      const check = verifyChain(parsed);
      const prefix = check.ok ? parsed : parsed.slice(0, check.index);
      if (prefix.length !== lines.length) {
        // Preserve the valid prefix; quarantine a copy of the corrupt file.
        const q = file + '.corrupt-' + Date.now();
        try { copyFileSync(file, q); } catch { this.corruptUnresolved = true; }
        if (!this.corruptUnresolved) {
          const tmp = file + '.tmp-' + process.pid;
          writeFileSync(tmp, prefix.map((r) => JSON.stringify(r)).join('\n') + (prefix.length ? '\n' : ''));
          renameSync(tmp, file);
          this.recoveredFromCorrupt = q;
        }
        this.records = prefix;
      } else this.records = parsed;
    }
  }
  get head() { return this.records.length ? this.records[this.records.length - 1].hash : GENESIS; }
  get count() { return this.records.length; }

  /**
   * Append a record. Fields: flow, method, blockContext, integrity,
   * policy, routing. Timestamp + prevHash + hash are added here.
   */
  append({ flow, method = null, blockContext = null, integrity = null, policy = null, routing = null, detail = null }) {
    const rec = {
      seq: this.records.length,
      ts: new Date().toISOString(),
      flow, method, blockContext, integrity, policy, routing, detail,
      prevHash: this.head,
    };
    if (this.corruptUnresolved) throw new Error('evidence file corrupt and quarantine failed; refusing to append');
    rec.hash = hashRecord(rec);
    appendFileSync(this.file, JSON.stringify(rec) + '\n');
    const fd = openSync(this.file, 'r'); try { fsyncSync(fd); } finally { closeSync(fd); }
    this.records.push(rec);
    return rec;
  }
}

/** Pure verification — usable by third parties on an exported log. */
export function verifyChain(records) {
  let prev = GENESIS;
  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    if (r.seq !== i) return { ok: false, index: i, reason: `seq ${r.seq} != ${i}` };
    if (r.prevHash !== prev) return { ok: false, index: i, reason: 'prevHash mismatch' };
    let h; try { h = hashRecord(r); } catch (e) { return { ok: false, index: i, reason: String(e.message) }; }
    if (h !== r.hash) return { ok: false, index: i, reason: 'hash mismatch (record modified)' };
    prev = r.hash;
  }
  return { ok: true, count: records.length, root: prev };
}

export function loadChainFile(file) {
  return readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
}
