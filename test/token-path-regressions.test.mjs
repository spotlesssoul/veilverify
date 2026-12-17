// Regression: BEP-20 Public Demo defects found live at d94b254.
// 1) PUB_SLOTS WBNB key was hand-lowercased with a typo (…baebb2… instead
//    of …baebf2…), so WBNB in ANY case was "unknown slot".
// 2) eth_getProof slot derivation padded the 0x-prefixed address to 66
//    chars then sliced 2, leaving an 'x' nibble -> hb() produced NaN ->
//    real keccak threw BigInt(NaN). The old harness masked this by
//    stubbing keccak with Uint8Array.from (NaN -> 0). This harness uses
//    the REAL site keccak/hb/hexOf/rlp segment; only MPT verdicts are
//    stubbed after extraction.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { keccak256, encodeAbiParameters } from 'viem';

const USDT = '0x55d398326f99059fF775485246999027B3197955';
const WBNB = '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c';
const BURN = '0x000000000000000000000000000000000000dEaD';
const HOLDER = '0x52908400098527886E0F7030069857D2E4169EE7';
const HEADER = { number: '0x10', hash: '0x' + 'ab'.repeat(32), stateRoot: '0x' + 'cd'.repeat(32) };
const expectedSlot = (holder, idx) =>
  keccak256(encodeAbiParameters([{ type: 'address' }, { type: 'uint256' }], [holder, BigInt(idx)]));

function harness({ claim = 42n, accountAbsent = false, slotAbsent = false } = {}) {
  const site = readFileSync(new URL('../site/index.html', import.meta.url), 'utf8');
  const start = site.indexOf('const RC=');
  const end = site.search(/\r?\nshow\(viewOf\[/);
  assert.ok(start > 0 && end > start, 'site crypto+demo segment found');
  const elements = {};
  const el = (id) => (elements[id] ??= { value: '', style: {}, className: '', innerHTML: '' });
  const calls = [];
  const fetchMock = async (url, opts) => {
    const req = JSON.parse(opts.body);
    calls.push({ url, method: req.method, params: req.params });
    let result;
    if (req.method === 'eth_getBlockByNumber') result = HEADER;
    else if (req.method === 'eth_call') result = '0x' + claim.toString(16).padStart(64, '0');
    else if (req.method === 'eth_getProof') result = {
      address: req.params[0], balance: '0x0', nonce: '0x1',
      codeHash: req.params[0] === WBNB ? '0xb7d84205eaaf83ce7b3940c6beaad6d22790255e34a9a2b486aa8cdfff118fe6' : '0x97a48aa4c129657440dafdacd4c836389734d28cc4a0ca7403e68da660a74a59', storageHash: '0x' + '22'.repeat(32),
      accountProof: ['0x00'],
      storageProof: [{ key: req.params[1][0], proof: ['0x00'], value: '0x' + claim.toString(16) }],
    };
    else throw new Error('unexpected ' + req.method);
    return { ok: true, headers: { get: () => null },
      text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result }) };
  };
  const ctx = vm.createContext({
    document: { getElementById: el }, fetch: fetchMock,
    performance: { now: () => 0 }, AbortSignal,
    esc: (x) => String(x), D: {}, fx: { stateRoot: HEADER.stateRoot, address: WBNB, proof: { accountProof: [] } },
  });
  vm.runInContext(site.slice(start, end), ctx);
  // Stub only MPT verdicts + account RLP shape; keccak/hb/hexOf stay real.
  ctx.verifyProof = () => accountAbsent ? { ok: true, absent: true, value: [] } : { ok: true, value: 'acct' };
  ctx.verifyProofKey = () => slotAbsent ? { ok: true, absent: true, value: [] } : { ok: true, value: 'slotval' };
  ctx.rlp = (b) => b === 'acct'
    ? [[[1], [], Array(32).fill(0x22), [...Buffer.from((el('pubToken').value.toLowerCase().includes('bb4c') ? 'b7d84205eaaf83ce7b3940c6beaad6d22790255e34a9a2b486aa8cdfff118fe6' : '97a48aa4c129657440dafdacd4c836389734d28cc4a0ca7403e68da660a74a59'),'hex')]], 4]
    : [[0x2a], 7]; // storage value 42
  return { run: ctx.runPublicVerify, el, calls };
}

for (const [name, token, idx] of [['USDT', USDT, 1], ['WBNB', WBNB, 3]]) {
  for (const variant of [token, token.toLowerCase(), '0x' + token.slice(2).toUpperCase()]) {
    test(`public token ${name} (${variant === token ? 'checksummed' : variant === token.toLowerCase() ? 'lowercase' : 'uppercase'}): known slot ${idx}, exact slot key, VERIFIED, no NaN`, async () => {
      const h = harness();
      h.el('pubWallet').value = HOLDER;
      h.el('pubToken').value = variant;
      await h.run('token');
      const out = h.el('pubOut').innerHTML;
      assert.doesNotMatch(out, /NaN|unknown for token/);
      assert.match(out, /VERIFIED tier 3/);
      const proof = h.calls.find((c) => c.method === 'eth_getProof');
      assert.equal(proof.params[0], token, 'proof on checksummed token');
      assert.equal(proof.params[1][0], expectedSlot(HOLDER, idx), 'exact mapping slot key');
      const call = h.calls.find((c) => c.method === 'eth_call');
      assert.equal(call.params[0].to, token);
      assert.ok(call.params[0].data.toLowerCase().endsWith(HOLDER.slice(2).toLowerCase().padStart(64, '0')));
    });
  }
}

test('public token empty defaults: BURN holder + USDT, slot 1, VERIFIED (live NaN regression)', async () => {
  const h = harness();
  h.el('pubWallet').value = '';
  h.el('pubToken').value = '';
  await h.run('token');
  assert.doesNotMatch(h.el('pubOut').innerHTML, /NaN/);
  assert.match(h.el('pubOut').innerHTML, /VERIFIED tier 3/);
  const proof = h.calls.find((c) => c.method === 'eth_getProof');
  assert.equal(proof.params[0], USDT);
  assert.equal(proof.params[1][0], expectedSlot(BURN, 1));
});

test('public token unknown contract: UNVERIFIED before any network request', async () => {
  const h = harness();
  h.el('pubWallet').value = HOLDER;
  h.el('pubToken').value = '0x1111111111111111111111111111111111111111';
  await h.run('token');
  assert.equal(h.calls.length, 0);
  assert.match(h.el('pubOut').innerHTML, /UNVERIFIED.*slot index unknown/);
});

test('public token absence: slot absent proves 0; account absent is UNVERIFIED', async () => {
  const h = harness({ claim: 0n, slotAbsent: true });
  h.el('pubWallet').value = HOLDER;
  h.el('pubToken').value = USDT.toLowerCase();
  await h.run('token');
  assert.match(h.el('pubOut').innerHTML, /VERIFIED tier 3/);
  assert.match(h.el('pubOut').innerHTML, /Proven balance: <span class="mono">0 raw token base units/);
  assert.match(h.el('pubOut').innerHTML, /absence proof/);

  const h2 = harness({ claim: 0n, accountAbsent: true });
  h2.el('pubWallet').value = HOLDER;
  h2.el('pubToken').value = USDT.toLowerCase();
  await h2.run('token');
  assert.match(h2.el('pubOut').innerHTML, /UNVERIFIED.*token contract account absent/);
  assert.doesNotMatch(h2.el('pubOut').innerHTML, /<b>VERIFIED/);
});

test('local parity: config slot map keys derived from exact USDT/WBNB, parseAddress cases', async () => {
  const { TOKEN_BALANCE_SLOT, USDT: cUSDT, WBNB: cWBNB, BURN: cBURN } = await import('../src/config.mjs');
  const { parseAddress } = await import('../src/address.mjs');
  const { deriveMappingSlot } = await import('../src/verifier.mjs');
  assert.equal(cUSDT, USDT); assert.equal(cWBNB, WBNB); assert.equal(cBURN, BURN);
  assert.deepEqual(TOKEN_BALANCE_SLOT, { [USDT.toLowerCase()]: 1, [WBNB.toLowerCase()]: 3 });
  for (const t of [USDT, WBNB]) {
    for (const v of [t, t.toLowerCase(), '0x' + t.slice(2).toUpperCase()]) {
      assert.equal(parseAddress(v, USDT, 'token contract address'), t);
      assert.notEqual(TOKEN_BALANCE_SLOT[parseAddress(v, USDT, 'token').toLowerCase()], undefined);
    }
  }
  assert.equal(parseAddress('', USDT, 'token contract address'), USDT, 'empty token = USDT');
  assert.equal(parseAddress('', BURN, 'wallet address'), BURN, 'empty holder = BURN');
  assert.equal(deriveMappingSlot(HOLDER, 1), expectedSlot(HOLDER, 1));
  assert.equal(deriveMappingSlot(BURN, 3), expectedSlot(BURN, 3));
});

test('local token: malformed header types from one provider do not crash verifier (M1)', async () => {
  const { verifyTokenBalanceLive, deriveMappingSlot } = await import('../src/verifier.mjs');
  const providers = [{ name: 'a', url: 'https://a.example' }, { name: 'b', url: 'https://b.example' }, { name: 'bad', url: 'https://bad.example' }];
  const slot = deriveMappingSlot(BURN, 1);
  const rpcFn = async (url, method, params) => {
    if (method === 'eth_getBlockByNumber' && params[0] === 'finalized') return { result: HEADER, ms: 1 };
    if (method === 'eth_getBlockByNumber') return { result: url.includes('bad')
      ? { number: HEADER.number, hash: 123, stateRoot: { evil: true } } : HEADER, ms: 1 };
    if (method === 'eth_call') return { result: '0x' + '0'.repeat(64), ms: 1 };
    if (method === 'eth_getProof') return { result: { address: USDT, balance: '0x0', nonce: '0x1',
      codeHash: req.params[0] === WBNB ? '0xb7d84205eaaf83ce7b3940c6beaad6d22790255e34a9a2b486aa8cdfff118fe6' : '0x97a48aa4c129657440dafdacd4c836389734d28cc4a0ca7403e68da660a74a59', storageHash: '0x' + '22'.repeat(32), accountProof: [],
      storageProof: [{ key: slot, value: '0x0', proof: [] }] }, ms: 1 };
    throw new Error('unexpected ' + method);
  };
  const v = await verifyTokenBalanceLive({ rpcFn, providers, proofProvider: providers[0],
    token: USDT, holder: BURN, slotIndex: 1, headerTimeoutMs: 2000, claimTimeoutMs: 2000, proofTimeoutMs: 2000,
    encodeBalanceOf: (h) => '0x70a08231' + h.slice(2).toLowerCase().padStart(64, '0'), decodeBalanceOf: () => 0n });
  assert.equal(v.status, 'UNVERIFIED'); // empty proof, fail-closed, no TypeError/500
});

test('local token: non-string address input and invalid slot rejected pre-network', async () => {
  const { parseAddress } = await import('../src/address.mjs');
  const { deriveMappingSlot, verifyTokenBalanceLive } = await import('../src/verifier.mjs');
  for (const bad of [[], [USDT], 123, {}]) assert.throws(() => parseAddress(bad, USDT, 'token contract address'), /expected a string/);
  assert.throws(() => deriveMappingSlot('0x1234', 1), /20-byte/);
  assert.throws(() => deriveMappingSlot(BURN, -1), /slotIndex/);
  assert.throws(() => deriveMappingSlot(BURN, 2n ** 256n), /slotIndex/);
  let calls = 0;
  await assert.rejects(verifyTokenBalanceLive({ rpcFn: async () => { calls++; throw new Error('network'); },
    providers: [{ name: 'a', url: 'https://a.example' }, { name: 'b', url: 'https://b.example' }],
    proofProvider: { name: 'a', url: 'https://a.example' }, token: '0x1234', holder: BURN, slotIndex: 1,
    encodeBalanceOf: () => '0x', decodeBalanceOf: () => 0n }), /20-byte/);
  assert.equal(calls, 0);
});
