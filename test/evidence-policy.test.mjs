import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EvidenceChain, verifyChain, canonical } from '../src/evidence.mjs';
import { DEFAULT_POLICY, checkRpc, checkTransfer } from '../src/policy.mjs';

test('evidence chain appends, links, verifies; tamper detected', () => {
  const file = join(mkdtempSync(join(tmpdir(), 'ev-')), 'evidence.jsonl');
  const chain = new EvidenceChain(file);
  chain.append({ flow: 'a', method: 'eth_getBalance', integrity: { status: 'VERIFIED' } });
  chain.append({ flow: 'b', method: 'eth_call', integrity: { status: 'REJECTED' } });
  const check = verifyChain(chain.records);
  assert.equal(check.ok, true);
  assert.equal(check.root, chain.head);
  const tampered = chain.records.map((r) => ({ ...r }));
  tampered[0].integrity = { status: 'UNVERIFIED' };
  assert.equal(verifyChain(tampered).ok, false);
  const reordered = [chain.records[1], chain.records[0]];
  assert.equal(verifyChain(reordered).ok, false);
  // reload from disk verifies too
  assert.equal(new EvidenceChain(file).count, 2);
});

test('canonical JSON is key-order independent', () => {
  assert.equal(canonical({ b: 1, a: { d: 2, c: 3 } }), canonical({ a: { c: 3, d: 2 }, b: 1 }));
});

test('policy: rpc allowlist enforced', () => {
  assert.equal(checkRpc(DEFAULT_POLICY, { method: 'eth_getBalance', host: 'bsc-dataseed.bnbchain.org' }).allow, true);
  assert.equal(checkRpc(DEFAULT_POLICY, { method: 'eth_sendTransaction', host: 'bsc-dataseed.bnbchain.org' }).allow, false);
  assert.equal(checkRpc(DEFAULT_POLICY, { method: 'eth_getBalance', host: 'evil.example' }).allow, false);
});

test('policy: transfer chain/value/destination enforced', () => {
  const to = '0x000000000000000000000000000000000000dEaD';
  assert.equal(checkTransfer(DEFAULT_POLICY, { chainId: 97, valueWei: '1000', to }).allow, true);
  assert.equal(checkTransfer(DEFAULT_POLICY, { chainId: 1, valueWei: '1000', to }).allow, false);
  assert.equal(checkTransfer(DEFAULT_POLICY, { chainId: 97, valueWei: (10n ** 18n).toString(), to }).allow, false);
  assert.equal(checkTransfer(DEFAULT_POLICY, { chainId: 97, valueWei: '1000', to: 'nope' }).allow, false);
});
