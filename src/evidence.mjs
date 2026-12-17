// Evidence hash-chain.
//
// Each record commits to the previous record's hash. Anchoring the head
// root on BSC testnet proves the log was not modified AFTER anchoring.
// It does NOT prove a request traversed Nym, and does NOT prove a gateway
// answered honestly — those claims need the verifier / routing report.
// Only the root (bytes32) + record count ever go onchain: never wallet
// addresses, RPC payloads, or other sensitive data.
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync } from 'node:fs';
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
      try {
        this.records = readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
        const check = verifyChain(this.records);
        if (!check.ok) throw new Error(`broken at ${check.index}: ${check.reason}`);
      } catch (e) { // quarantine corrupt chain instead of bricking startup
        const q = file + '.corrupt-' + Date.now();
        try { renameSync(file, q); } catch {}
        this.records = []; this.recoveredFromCorrupt = q;
      }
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
    rec.hash = hashRecord(rec);
    appendFileSync(this.file, JSON.stringify(rec) + '\n');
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
