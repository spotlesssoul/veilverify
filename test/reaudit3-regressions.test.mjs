// Re-audit 52a9653 round 3: guard DNS completeness, receipt cross-check,
// evidence prefix preservation, IP-difference honesty, wording.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import dns from 'node:dns';
import { installGuard, armGuard } from '../src/guard.mjs';
import { validateReceiptPair } from '../src/receipt.mjs';
import { EvidenceChain } from '../src/evidence.mjs';
import { buildReport, reportMarkdown, redactIp } from '../src/report.mjs';

test('guard: resolveTlsa + lookupService blocked after arm (callback, promises, Resolver)', async () => {
  installGuard(); armGuard([]);
  const blocked = (p) => assert.rejects(p, /GUARD_BLOCKED/);
  // resolveTlsa absent on some Node/platform builds (Node 22 Windows): absent API
  // cannot egress; where present it must be guarded. Feature-detect, never assume.
  if (typeof dns.promises.resolveTlsa === 'function') await blocked(dns.promises.resolveTlsa('_443._tcp.example.com'));
  await blocked(dns.promises.lookupService('8.8.8.8', 53));
  const pr = new dns.promises.Resolver();
  if (typeof pr.resolveTlsa === 'function') await blocked(pr.resolveTlsa('_443._tcp.example.com'));
  const cbErr = await new Promise((res) => dns.lookupService('8.8.8.8', 53, (e) => res(e)));
  assert.match(String(cbErr?.message ?? cbErr), /GUARD_BLOCKED/);
  if (typeof dns.resolveTlsa === 'function') {
    const cbErr2 = await new Promise((res) => dns.resolveTlsa('_443._tcp.example.com', (e) => res(e)));
    assert.match(String(cbErr2?.message ?? cbErr2), /GUARD_BLOCKED/);
  }
});

test('receipt pair: disagreement / missing second provider never verifies', () => {
  const base = { transactionHash: '0x' + 'aa'.repeat(32), status: '0x1', blockNumber: '0x10',
    blockHash: '0x' + 'bb'.repeat(32), from: '0x' + '11'.repeat(20), to: '0x' + '22'.repeat(20), contractAddress: null };
  assert.equal(validateReceiptPair(base, { ...base }, { txHash: base.transactionHash }).ok, true);
  assert.equal(validateReceiptPair(base, null, {}).ok, false);
  assert.equal(validateReceiptPair(base, { ...base, blockHash: '0x' + 'cc'.repeat(32) }, {}).ok, false);
  assert.equal(validateReceiptPair(base, { ...base, status: '0x0' }, {}).ok, false);
  assert.equal(validateReceiptPair({ ...base, contractAddress: '0x' + '33'.repeat(20) },
    { ...base, contractAddress: '0x' + '33'.repeat(20) },
    { contractAddress: '0x' + '44'.repeat(20) }).ok, false);
});

test('evidence: corrupt tail preserves valid prefix, quarantines copy', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vv-ev-'));
  const file = join(dir, 'evidence.jsonl');
  const c1 = new EvidenceChain(file);
  c1.append({ flow: 'a' }); c1.append({ flow: 'b' });
  writeFileSync(file, readFileSync(file, 'utf8') + '{"seq":2,"broken"\n');
  const c2 = new EvidenceChain(file);
  assert.equal(c2.count, 2);
  assert.ok(c2.recoveredFromCorrupt);
  c2.append({ flow: 'c' });
  assert.equal(new EvidenceChain(file).count, 3);
});

test('report: different from pre-redaction boolean only; invalid IP never echoed', () => {
  assert.equal(redactIp('not-an-ip'), 'unavailable (invalid echo response)');
  const r = buildReport({ generatedAt: 'x', coverTraffic: true, tunnelSetupMs: 1,
    ips: { direct: '104.29.1.2', mixnetExit: '104.29.1.2', different: false, evil: 'drop-me' },
    bypass: null, latency: {}, guardAllowHosts: [] });
  assert.equal(r.part2_sourceIp.different, false);
  assert.equal(r.part2_sourceIp.evil, undefined);
  assert.match(reportMarkdown(r), /Different: \*\*false\*\*/);
  const r2 = buildReport({ generatedAt: 'x', coverTraffic: true, tunnelSetupMs: 1,
    ips: { direct: '104.29.xxx.xxx (redacted)', mixnetExit: '104.29.1.2' },
    bypass: null, latency: {}, guardAllowHosts: [] });
  assert.match(reportMarkdown(r2), /Different: \*\*not measured\*\*/);
});

test('wording: submission honest limits + export truncation label', () => {
  // Windows regressions: fsync must use write handle (read fd = EPERM), child cwd fileURLToPath
  for (const f of ['../src/evidence.mjs','../src/anchor.mjs']) assert.doesNotMatch(readFileSync(new URL(f, import.meta.url),'utf8'), /openSync\([^)]*'r'\)/);
  assert.match(readFileSync(new URL('./reaudit2-regressions.test.mjs', import.meta.url),'utf8'), /fileURLToPath\(new URL\('\.\.'/);
  const sub = readFileSync(new URL('../SUBMISSION-PACKAGE.md', import.meta.url), 'utf8');
  assert.match(sub, /two distinct testnet/);
  assert.doesNotMatch(sub, /every flow, verdict, and policy decision/);
  assert.doesNotMatch(sub, /Anchoring proves the report was not/);
  const pub = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
  assert.match(pub, /latest 50 records/);
  assert.match(pub, /anchorResetBtn/);
});
