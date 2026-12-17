// Regression: a wording patch once broke `npm start` with a SyntaxError in
// src/report.mjs (apostrophe inside a single-quoted string) while the unit
// suite stayed green, because no test imported the report/server modules.
// Importing src/server.mjs would start listening + the Nym tunnel, so this
// test imports the report module for real and syntax-checks every src
// module (server, supervisor, cli included) without executing them.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { buildReport, reportMarkdown } from '../src/report.mjs';

test('startup modules parse and report builds (wording-patch regression)', () => {
  const srcDir = new URL('../src/', import.meta.url);
  const modules = readdirSync(srcDir).filter((f) => f.endsWith('.mjs'));
  assert.ok(modules.includes('server.mjs') && modules.includes('report.mjs'));
  for (const m of modules) {
    const r = spawnSync(process.execPath, ['--check', fileURLToPath(new URL(m, srcDir))], { encoding: 'utf8' });
    assert.equal(r.status, 0, `${m} must parse: ${r.stderr}`);
  }
  const report = buildReport({ generatedAt: 'test', coverTraffic: true, tunnelSetupMs: 1 });
  assert.ok(report.boundaries.some((b) => b.includes('does not eliminate all traffic-correlation risks')));
  assert.ok(reportMarkdown(report).includes('Routing Report'));
});
