// Regression CRITICAL: Public BEP-20 storage proof INVALID 8/8.
// Root cause: storage trie key is keccak(slot); site passed raw slot bytes
// to verifyProofKey (which expects pre-hashed key, cf. verifyProof hashing
// address; local verifier useKeyHashing:true). Real captured USDT proof
// fixture through the REAL site code, no MPT stubs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const fx = JSON.parse(readFileSync(new URL('./fixtures/usdt-proof.json', import.meta.url), 'utf8'));
const HEADER = { number: fx.height, hash: fx.hash, stateRoot: fx.stateRoot };
const claim = BigInt(fx.proof.storageProof[0].value);

function harness(proof) {
  const site = readFileSync(new URL('../site/index.html', import.meta.url), 'utf8');
  const start = site.indexOf('const RC=');
  const end = site.search(/\r?\nshow\(viewOf\[/);
  assert.ok(start > 0 && end > start);
  const elements = {};
  const el = (id) => (elements[id] ??= { value: '', style: {}, className: '', innerHTML: '' });
  const fetchMock = async (url, opts) => {
    const req = JSON.parse(opts.body);
    let result;
    if (req.method === 'eth_getBlockByNumber') result = HEADER;
    else if (req.method === 'eth_call') result = '0x' + claim.toString(16).padStart(64, '0');
    else if (req.method === 'eth_getProof') result = proof;
    else throw new Error('unexpected ' + req.method);
    return { ok: true, headers: { get: () => null },
      text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result }) };
  };
  const ctx = vm.createContext({
    document: { getElementById: el }, fetch: fetchMock,
    performance: { now: () => 0 }, AbortSignal,
    esc: (x) => String(x), D: {}, fx: { stateRoot: fx.stateRoot, address: fx.token, proof: fx.proof },
  });
  vm.runInContext(site.slice(start, end), ctx);
  return { run: ctx.runPublicVerify, el };
}

test('real USDT storage proof verifies VERIFIED tier 3 in Public Demo (keccak slot key)', async () => {
  const h = harness(fx.proof);
  h.el('pubWallet').value = fx.holder;
  h.el('pubToken').value = fx.token;
  await h.run('token');
  const out = h.el('pubOut').innerHTML;
  assert.doesNotMatch(out, /INVALID|node hash mismatch/);
  assert.match(out, /VERIFIED tier 3/);
  assert.ok(out.includes(claim.toString()), 'proven = fixture balanceOf value');
});

test('tampered real storage proof node still REJECTED', async () => {
  const proof = JSON.parse(JSON.stringify(fx.proof));
  const nodes = proof.storageProof[0].proof;
  const last = nodes[nodes.length - 1];
  nodes[nodes.length - 1] = last.slice(0, -2) + (last.endsWith('ff') ? '00' : 'ff');
  const h = harness(proof);
  h.el('pubWallet').value = fx.holder;
  h.el('pubToken').value = fx.token;
  await h.run('token');
  assert.match(h.el('pubOut').innerHTML, /REJECTED/);
});
