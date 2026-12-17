// Behavior regression: chosen wallet address actually reaches RPC/proof
// on BOTH interfaces (friend audit finding 3). Public Demo code is
// extracted from site/index.html and executed with a mock fetch that
// captures every JSON-RPC request; local path uses the real verifier
// with a mock rpcFn capture. No network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { keccak256 } from 'viem';

const CHOSEN = '0x52908400098527886E0F7030069857D2E4169EE7';
const BURN = '0x000000000000000000000000000000000000dEaD';
const USDT = '0x55d398326f99059fF775485246999027B3197955';
const HEADER = { number: '0x10', hash: '0x' + 'ab'.repeat(32), stateRoot: '0x' + 'cd'.repeat(32) };

function publicHarness({ proofAvailable = true } = {}) {
  const site = readFileSync(new URL('../site/index.html', import.meta.url), 'utf8');
  const start = site.indexOf('const PUB_PROVIDERS=');
  const end = site.search(/\r?\nshow\(viewOf\[/);
  assert.ok(start > 0 && end > start, 'public demo segment found');
  const code = site.slice(start, end);
  const elements = {};
  const el = (id) => (elements[id] ??= { value: '', style: {}, className: '', innerHTML: '' });
  const calls = [];
  const fetchMock = async (url, opts) => {
    const req = JSON.parse(opts.body);
    calls.push({ url, method: req.method, params: req.params });
    let result;
    if (req.method === 'eth_getBlockByNumber') result = HEADER;
    else if (req.method === 'eth_getBalance') result = '0x2a';
    else if (req.method === 'eth_call') result = '0x' + (42).toString(16).padStart(64, '0');
    else if (req.method === 'eth_getProof') {
      if (!proofAvailable) throw new Error('proof provider down');
      result = { address: req.params[0], balance: '0x2a', nonce: '0x0', codeHash: '0x'+'11'.repeat(32), storageHash: '0x'+'22'.repeat(32), accountProof: ['0x00'],
        storageProof: [{ key: req.params[1]?.[0], proof: ['0x00'], value: '0x2a' }] };
    } else throw new Error('unexpected ' + req.method);
    return { ok: true, headers: { get: () => null }, text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result }) };
  };
  const ctx = vm.createContext({
    document: { getElementById: el },
    fetch: fetchMock,
    performance: { now: () => 0 },
    AbortSignal,
    esc: (x) => String(x),
    hexOf: (b) => Buffer.from(b).toString('hex'),
    hb: (h) => { h = h.replace(/^0x/, ''); const a = []; for (let i = 0; i < h.length; i += 2) a.push(parseInt(h.substr(i, 2), 16)); return a; }, // exact site hb
    keccak: (bytes) => Buffer.from(keccak256(Uint8Array.from(bytes)).slice(2), 'hex'),
    verifyProof: () => ({ ok: true, value: 'acct' }),
    verifyProofKey: () => ({ ok: true, value: 'slot' }),
    rlp: (b) => [[[], [0x2a], Buffer.alloc(32, 7), Buffer.alloc(32, 9)], b.length],
  });
  vm.runInContext(code + '\n;globalThis.__run = runPublicVerify;', ctx);
  return { run: ctx.__run, el, calls };
}

test('public demo: chosen address queried for balance + proof; VERIFIED', async () => {
  const h = publicHarness();
  h.el('pubWallet').value = CHOSEN.toLowerCase();
  await h.run('native');
  const bal = h.calls.filter((c) => c.method === 'eth_getBalance');
  const proof = h.calls.filter((c) => c.method === 'eth_getProof');
  assert.ok(bal.length >= 2 && bal.every((c) => c.params[0] === CHOSEN), JSON.stringify(bal));
  assert.ok(proof.length >= 1 && proof.every((c) => c.params[0] === CHOSEN));
  assert.match(h.el('pubOut').innerHTML, /VERIFIED tier 3/);
  assert.match(h.el('pubOut').innerHTML, new RegExp(CHOSEN));
});

test('public demo: bad checksum rejected before any network request', async () => {
  const h = publicHarness();
  h.el('pubWallet').value = '0x52908400098527886e0F7030069857D2E4169EE7'; // bad EIP-55
  await h.run('native');
  assert.equal(h.calls.length, 0, 'no RPC sent for invalid checksum');
  assert.match(h.el('pubOut').innerHTML, /UNVERIFIED.*checksum/);
});

test('public demo: token slot + balanceOf use chosen holder; empty = BURN', async () => {
  const h = publicHarness();
  h.el('pubWallet').value = CHOSEN;
  h.el('pubToken').value = '';
  await h.run('token');
  const call = h.calls.find((c) => c.method === 'eth_call');
  assert.equal(call.params[0].to, USDT);
  assert.ok(call.params[0].data.toLowerCase().includes(CHOSEN.slice(2).toLowerCase()), 'balanceOf(holder)');
  const proof1 = h.calls.find((c) => c.method === 'eth_getProof');
  assert.equal(proof1.params[0], USDT);
  const slotChosen = proof1.params[1][0];

  const h2 = publicHarness();
  h2.el('pubWallet').value = ''; // empty -> BURN holder, same as local console
  h2.el('pubToken').value = '';
  await h2.run('token');
  const call2 = h2.calls.find((c) => c.method === 'eth_call');
  assert.ok(call2.params[0].data.toLowerCase().includes(BURN.slice(2).toLowerCase()), 'empty wallet = BURN holder');
  const slotBurn = h2.calls.find((c) => c.method === 'eth_getProof').params[1][0];
  assert.notEqual(slotChosen, slotBurn, 'storage slot key derives from holder');
});

test('public demo: proof unavailable => UNVERIFIED; fake balance => REJECTED', async () => {
  const h = publicHarness({ proofAvailable: false });
  h.el('pubWallet').value = CHOSEN;
  await h.run('native');
  assert.match(h.el('pubOut').innerHTML, /UNVERIFIED.*proof unavailable/);

  const h2 = publicHarness();
  h2.el('pubWalletAtk').value = CHOSEN;
  await h2.run('fake');
  assert.match(h2.el('pubAtkOut').innerHTML, /REJECTED/);
  assert.ok(h2.calls.filter((c) => c.method === 'eth_getBalance').every((c) => c.params[0] === CHOSEN));
});

test('local console path: token holder reaches eth_call slot proof; empty = BURN', async () => {
  const { verifyTokenBalanceLive } = await import('../src/verifier.mjs');
  const { parseAddress } = await import('../src/address.mjs');
  assert.equal(parseAddress('', BURN, 'wallet address'), BURN);
  const seen = [];
  const rpcFn = async (url, method, params) => {
    seen.push([method, params]);
    if (method === 'eth_getBlockByNumber') return { result: HEADER, ms: 1 };
    if (method === 'eth_call') return { result: '0x' + '0'.repeat(64), ms: 1 };
    if (method === 'eth_getProof') return { result: { address: params[0], accountProof: [], storageProof: [] }, ms: 1 };
    throw new Error('unexpected ' + method);
  };
  const providers = [{ name: 'a', url: 'https://a.example' }, { name: 'b', url: 'https://b.example' }];
  await verifyTokenBalanceLive({ rpcFn, providers, proofProvider: providers[0],
    token: USDT, holder: CHOSEN, slotIndex: 1,
    encodeBalanceOf: (holder) => '0x70a08231' + holder.slice(2).toLowerCase().padStart(64, '0'),
    decodeBalanceOf: () => 0n }).catch(() => {});
  const calls = seen.filter(([m]) => m === 'eth_call');
  assert.ok(calls.length >= 1 && calls.every(([, p]) => JSON.stringify(p).toLowerCase().includes(CHOSEN.slice(2).toLowerCase())),
    'local eth_call carries chosen holder');
  const proofs = seen.filter(([m]) => m === 'eth_getProof');
  assert.ok(proofs.length >= 1 && proofs.every(([, p]) => p[0] === USDT), 'local proof queried on token contract');
});
