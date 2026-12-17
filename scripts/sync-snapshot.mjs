// Single dated dataset source (audit P0-3).
// Recomputes latency from the raw samples, rebuilds the routing report,
// and injects ONE snapshot object into site/index.html + README table +
// data/snapshot.json, so dashboard / export / README / routing-report.md
// can never drift onto different snapshots again.
// Run after any new measured run: node scripts/sync-snapshot.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildReport, reportMarkdown, median, p95 } from '../src/report.mjs';
import { createHash } from 'node:crypto';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => JSON.parse(readFileSync(join(ROOT, p), 'utf8'));

const prevReport = read('data/routing-report.json');
const bench = read('data/bench-direct.json');
const mixSamples = read('data/latency-samples.json');
const bypass = read('data/bypass.json');
const anchor = read('data/anchor-state.json');
const drill = read('data/recovery-drill.json');
const evidence = readFileSync(join(ROOT, 'data/evidence.jsonl'), 'utf8')
  .trim().split('\n').filter(Boolean).map((l) => JSON.parse(l));

// Preserve the browser proof fixture embedded in the current site.
const sitePath = join(ROOT, 'site/index.html');
let site = readFileSync(sitePath, 'utf8');
const m = site.match(/^const D=(\{.*\});\r?$/m);
if (!m) throw new Error('site snapshot object not found');
const prevD = JSON.parse(m[1]);

const latency = {};
for (const [flow, samples] of Object.entries(mixSamples)) {
  const direct = bench.latency?.[flow] ?? [];
  latency[flow] = {
    directSamples: direct, mixnetSamples: samples,
    directMedian: median(direct), directP95: p95(direct),
    mixnetMedian: median(samples), mixnetP95: p95(samples),
  };
}

const routing = buildReport({
  generatedAt: prevReport.generatedAt, // date of the measured run itself
  coverTraffic: prevReport.coverTraffic,
  tunnelSetupMs: prevReport.tunnelSetupMs,
  ips: prevReport.part2_sourceIp,
  bypass,
  latency,
  guardAllowHosts: prevReport.guardAllowHosts,
});
const routingMarkdown = reportMarkdown(routing);

const snapshot = {
  snapshotDate: routing.generatedAt,
  syncedAt: new Date().toISOString(),
  routing, routingMarkdown, anchor, drill, evidence,
  fixture: prevD.fixture,
  snapshot: routing.generatedAt,
  version: prevD.version ?? 'v0.1.0-beta',
};

writeFileSync(join(ROOT, 'data/routing-report.json'), JSON.stringify(routing, null, 2));
writeFileSync(join(ROOT, 'data/routing-report.md'), routingMarkdown);
writeFileSync(join(ROOT, 'data/snapshot.json'), JSON.stringify(snapshot, null, 2));
site = site.replace(/^const D=\{.*\};$/m, `const D=${JSON.stringify(snapshot).replace(/</g, '\\u003c')};`);
// Recompute CSP hashes: snapshot rewrite changes inline script bytes.
for (const tag of ['script', 'style']) {
  const body = site.match(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`))[1];
  const hash = 'sha256-' + createHash('sha256').update(body).digest('base64');
  site = site.replace(new RegExp(`(${tag}-src ')[^']+(')`), `$1${hash}$2`);
}
writeFileSync(sitePath, site);

// README latency table between markers, same numbers.
const rows = Object.entries(latency).map(([f, v]) =>
  `| ${f} | ${v.directMedian ?? '—'} / ${v.directP95 ?? '—'} | ${v.mixnetMedian ?? '—'} / ${v.mixnetP95 ?? '—'} | ${v.directSamples.length}/${v.mixnetSamples.length} |`).join('\n');
const table = `<!-- snapshot-latency:start -->\nMeasured snapshot ${routing.generatedAt} (single dataset: \`data/snapshot.json\`, synced ${snapshot.syncedAt}). Latency ms, median / observed p95 (small samples — tail observations, not stable benchmarks):\n\n| Flow | Direct | Mixnet | Samples (d/m) |\n|---|---|---|---|\n${rows}\n<!-- snapshot-latency:end -->`;
const readmePath = join(ROOT, 'README.md');
let readme = readFileSync(readmePath, 'utf8');
if (readme.includes('<!-- snapshot-latency:start -->')) {
  readme = readme.replace(/<!-- snapshot-latency:start -->[\s\S]*?<!-- snapshot-latency:end -->/, table);
} else {
  readme = readme.replace('## Attack Simulation', `${table}\n\n## Attack Simulation`);
}
writeFileSync(readmePath, readme);
console.log(`snapshot synced: measured ${routing.generatedAt}, bypass attempts ${bypass.results.length}, evidence ${evidence.length} records`);
for (const [f, v] of Object.entries(latency)) console.log(f, 'direct', v.directMedian, 'mixnet', v.mixnetMedian, '/', v.mixnetP95);
