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
  assert.match(site, /never anchored or logged publicly/);
  assert.match(site, /id="pubWallet"/); assert.match(site, /id="pubToken"/);
  assert.match(site, /Verify native BNB balance/); assert.match(site, /Verify BEP-20 balanceOf/);
  assert.match(site, /EIP-55 checksum mismatch/);
  assert.match(site, /finalized quorum not reached/);
});

test('local console input: same fields, live mixnet labeling', () => {
  assert.match(local, /id="walletInput"/); assert.match(local, /id="tokenInput"/);
  assert.match(local, /Verify native BNB balance/); assert.match(local, /Verify BEP-20 balanceOf/);
  assert.match(local, /only the evidence root is anchored onchain, never your address/);
});
