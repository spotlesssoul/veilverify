// Friend re-audit fbf0972: Public Demo header disagreement => REJECTED;
// absence proof => proven 0 / UNVERIFIED, never liar accusation.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { keccak256 } from 'viem';

const HEADER = { number: '0x10', hash: '0x' + 'ab'.repeat(32), stateRoot: '0x' + 'cd'.repeat(32) };
const FORK = { number: '0x10', hash: '0x' + 'ef'.repeat(32), stateRoot: '0x' + '12'.repeat(32) };

function harness({ forkNames = [], absent = false, absentSlot = false, claim = '0x0' } = {}) {
  const site = readFileSync(new URL('../site/index.html', import.meta.url), 'utf8');
  const code = site.slice(site.indexOf('const PUB_PROVIDERS='), site.search(/\r?\nshow\(viewOf\[/));
  const elements = {};
  const el = (id) => (elements[id] ??= { value: '', style: {}, className: '', innerHTML: '' });
  const fetchMock = async (url, opts) => {
    const req = JSON.parse(opts.body);
    let result;
    if (req.method === 'eth_getBlockByNumber') {
      const isFork = forkNames.some((n) => url.includes(n));
      result = req.params[0] === 'finalized' ? HEADER : (isFork ? FORK : HEADER);
    } else if (req.method === 'eth_call') result = '0x' + BigInt(claim).toString(16).padStart(64,'0');
    else if (req.method === 'eth_getBalance') result = claim;
    else if (req.method === 'eth_getProof') result = { address: req.params[0], balance: '0x0', nonce: '0x0', codeHash: '0x97a48aa4c129657440dafdacd4c836389734d28cc4a0ca7403e68da660a74a59', storageHash: '0x'+'22'.repeat(32), accountProof: ['0x00'], storageProof: [{ key: req.params[1]?.[0], proof: ['0x00'], value: '0x0' }] };
    else throw new Error(req.method);
    return { ok: true, headers: { get: () => null }, text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result }) };
  };
  const ctx = vm.createContext({
    document: { getElementById: el }, fetch: fetchMock,
    performance: { now: () => 0 }, AbortSignal,
    esc: (x) => String(x),
    hexOf: (b) => Buffer.from(b).toString('hex'),
    hb: (h) => { h = h.replace(/^0x/, ''); const a = []; for (let i = 0; i < h.length; i += 2) a.push(parseInt(h.substr(i, 2), 16)); return a; },
    keccak: (bytes) => Buffer.from(keccak256(Uint8Array.from(bytes)).slice(2), 'hex'),
    verifyProof: () => absent ? { ok: true, absent: true, value: [] } : { ok: true, value: 'acct' },
    verifyProofKey: () => (absent || absentSlot) ? { ok: true, absent: true, value: [] } : { ok: true, value: 'slot' },
    rlp: (b) => [[[], [], Array(32).fill(0x22), [...Buffer.from('97a48aa4c129657440dafdacd4c836389734d28cc4a0ca7403e68da660a74a59','hex')]], 4],
  });
  vm.runInContext(code + '\n;globalThis.__run = runPublicVerify;', ctx);
  return { run: ctx.__run, el };
}

test('public demo: 3 agree + 1 fork header => REJECTED', async () => {
  const h = harness({ forkNames: ['48.club'], claim: '0x0' });
  await h.run('native');
  assert.match(h.el('pubOut').innerHTML, /REJECTED.*header disagreement/);
});
test('public demo: 2-2 header split => REJECTED', async () => {
  const h = harness({ forkNames: ['48.club', 'blastapi'], claim: '0x0' });
  await h.run('native');
  assert.match(h.el('pubOut').innerHTML, /REJECTED.*header disagreement/);
});
test('public demo: absence proof native => VERIFIED proven 0', async () => {
  const h = harness({ absent: true, claim: '0x0' });
  h.el('pubWallet').value = '0x52908400098527886E0F7030069857D2E4169EE7';
  await h.run('native');
  assert.match(h.el('pubOut').innerHTML, /VERIFIED tier 3/);
  assert.match(h.el('pubOut').innerHTML, /absence proof/);
});
test('public demo: absence proof token slot => VERIFIED proven 0, no liar claim', async () => {
  const h = harness({ absentSlot: true, claim: '0x0' });
  h.el('pubWallet').value = '0x52908400098527886E0F7030069857D2E4169EE7';
  await h.run('token');
  assert.match(h.el('pubOut').innerHTML, /VERIFIED tier 3/);
  assert.doesNotMatch(h.el('pubOut').innerHTML, /REJECTED|lying|MANIPULATED/);
});
test('site footer mentions Public Demo live direct RPC', () => {
  const site = readFileSync(new URL('../site/index.html', import.meta.url), 'utf8');
  assert.match(site, /Public Demo live verification/);
  assert.match(site, /storage proof unavailable \(60s browser timeout/);
});
