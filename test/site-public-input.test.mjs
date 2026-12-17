import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
const site = readFileSync(new URL('../site/index.html', import.meta.url), 'utf8');
const local = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');

test('public demo input: honest labels, no mixnet claim, no fixture substitution', () => {
  assert.match(site, /Public Demo — NOT Nym mixnet, NOT Private Routing/);
  assert.match(site, /providers see your IP/);
  assert.match(site, /No valid proof → UNVERIFIED/);
  assert.match(site, /no fixture substitution/);
  assert.match(site, /not anchored by this demo; RPC providers receive it and may log it/);
  assert.doesNotMatch(site, /never anchored or logged publicly/);
  assert.match(site, /id="pubWallet"/); assert.match(site, /id="pubToken"/);
  assert.match(site, /Verify native BNB balance/); assert.match(site, /Verify BEP-20 balanceOf/);
  assert.match(site, /EIP-55 checksum mismatch/);
  assert.match(site, /finalized quorum not reached/);
});

test('local console input: same fields, live mixnet labeling', () => {
  assert.match(local, /id="walletInput"/); assert.match(local, /id="tokenInput"/);
  assert.match(local, /Verify native BNB balance/); assert.match(local, /Verify BEP-20 balanceOf/);
  assert.match(local, /only the evidence root is anchored onchain and your address is not included in the anchor/);
});

import { redactIp, buildReport, reportMarkdown } from '../src/report.mjs';
const routingMd = readFileSync(new URL('../data/routing-report.md', import.meta.url), 'utf8');
const snapshot = readFileSync(new URL('../data/snapshot.json', import.meta.url), 'utf8');

test('audit fixes: direct IP redacted in public copies, evidence note kept', () => {
  assert.equal(redactIp('203.0.113.77'), '203.0.xxx.xxx (redacted)');
  const r = buildReport({ generatedAt: 't', coverTraffic: true, tunnelSetupMs: 1,
    ips: { direct: '203.0.113.77', mixnetExit: '198.51.100.9' }, bypass: null, latency: {}, guardAllowHosts: [] });
  assert.equal(r.part2_sourceIp.direct, '203.0.xxx.xxx (redacted)');
  assert.match(reportMarkdown(r), /Redaction note:.*does not alter the evidence hash-chain/);
  for (const pub of [site, routingMd, snapshot]) {
    assert.doesNotMatch(pub, /104\.29\.\d+\.\d+/);
    assert.match(pub, /104\.29\.xxx\.xxx \(redacted\)/);
  }
  assert.match(site, /Direct IP \(measured, redacted\)/);
  assert.match(local, /Direct IP \(recorded, redacted\)/);
});

test('audit fixes: page badges, snapshot dots, unanchored, verified styling', () => {
  assert.match(site, /PUBLIC DEMO · MAINNET READ · NOT MIXNET/);
  assert.match(site, /MEASURED SNAPSHOT · TESTNET ANCHOR/);
  assert.match(site, /class="dot snapshot"/);
  assert.match(site, /Protected in the measured run/);
  assert.doesNotMatch(site, /> Protected by Nym</);
  assert.match(site, /anchored · \$\{ev\.length-lastAnchor\.count\} unanchored/);
  assert.match(local, /LIVE LOCAL · MAINNET READ · NYM MIXNET/);
  assert.match(local, /unanchored/);
  assert.match(site, /\.atkout\.verified\{border-color:#1f9d55/);
  assert.match(site, /out\.className='atkout verified'/);
  assert.match(local, /\.atkout\.verified\{border-color:#1f9d55/);
});
