// Final limited patch regressions (friend P1 on RC c830dc0):
// fetchFinalizedHeight must not accept a single provider's finalized
// height. >=2 DISTINCT providers must agree on the same finalized
// tuple (number+hash+stateRoot); otherwise UNVERIFIED, fail-closed.
// The subsequent header quorum is bound to that tuple, not just number.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verifyBalanceLive, verifyTokenBalanceLive, judgeIntegrity, Status } from '../src/verifier.mjs';

const fx = JSON.parse(readFileSync(new URL('./fixtures/wbnb-proof.json', import.meta.url), 'utf8'));
const tfx = JSON.parse(readFileSync(new URL('./fixtures/usdt-proof.json', import.meta.url), 'utf8'));
const provenBalance = BigInt(fx.proof.balance).toString();
const tokenBalance = BigInt(tfx.proof.storageProof[0].value).toString();
const providers = ['a', 'b', 'c'].map((n) => ({ name: n, url: `https://${n}.example` }));
const nameOf = (url) => url.split('//')[1].split('.')[0];
const honestTuple = { number: fx.height, hash: fx.hash, stateRoot: fx.stateRoot };
// A rogue "unfinalized" tuple: different height/hash/root.
const rogueTuple = { number: '0x' + (BigInt(fx.height) + 5n).toString(16),
  hash: '0x' + 'ab'.repeat(32), stateRoot: '0x' + 'cd'.repeat(32) };

function rpc({ finalized, header = honestTuple, delay = {} }) {
  const calls = [];
  const fn = async (url, method, params) => {
    const name = nameOf(url);
    calls.push({ name, method, params });
    if (delay[name]) await new Promise((r) => setTimeout(r, delay[name]));
    if (method === 'eth_getBlockByNumber' && params[0] === 'finalized') {
      const t = finalized[name];
      if (!t) throw new Error(`${name} unreachable`);
      return { result: t, ms: 1 };
    }
    if (method === 'eth_getBlockByNumber') return { result: header, ms: 1 };
    if (method === 'eth_getBalance') return { result: '0x' + BigInt(provenBalance).toString(16), ms: 1 };
    if (method === 'eth_call') return { result: '0x' + BigInt(tokenBalance).toString(16).padStart(64, '0'), ms: 1 };
    if (method === 'eth_getProof') return { result: params[0] === tfx.token ? tfx.proof : fx.proof, ms: 1, bytes: 8000 };
    throw new Error('unexpected ' + method);
  };
  fn.calls = calls;
  return fn;
}
const live = (rpcFn, extra = {}) => verifyBalanceLive({ rpcFn, providers,
  proofProvider: providers[0], address: fx.address, proofRetries: 0,
  headerTimeoutMs: 300, claimTimeoutMs: 300, proofTimeoutMs: 1000, ...extra });

test('FQ-A single provider finalized response => UNVERIFIED, no fallback, nothing else fetched', async () => {
  const rpcFn = rpc({ finalized: { a: honestTuple } }); // b, c unreachable
  const v = await live(rpcFn);
  assert.equal(v.status, Status.UNVERIFIED);
  assert.match(v.reasons.join(' '), /finalized quorum not reached/);
  assert.ok(rpcFn.calls.every((c) => c.params[0] === 'finalized'),
    'must fail closed before headers/claims/proof');
});

test('FQ-B providers disagree on finalized tuple => UNVERIFIED', async () => {
  const other = { number: fx.height, hash: '0x' + '22'.repeat(32), stateRoot: '0x' + '33'.repeat(32) };
  const v = await live(rpc({ finalized: { a: honestTuple, b: other } })); // c unreachable
  assert.equal(v.status, Status.UNVERIFIED);
  assert.match(v.reasons.join(' '), /finalized quorum not reached/);
});

test('FQ-C rogue fast provider picks unfinalized block; honest quorum wins, VERIFIED at honest tuple', async () => {
  // Rogue 'a' answers instantly with an unfinalized tuple; b+c agree on
  // the real finalized tuple slightly later. Old median/race logic could
  // pick the rogue height; quorum logic must not.
  const rpcFn = rpc({ finalized: { a: rogueTuple, b: honestTuple, c: honestTuple },
    delay: { b: 60, c: 60 } });
  const v = await live(rpcFn);
  assert.equal(v.status, Status.VERIFIED);
  assert.equal(v.blockHeight, fx.height);
  assert.deepEqual([...v.finalizedTuple.providers].sort(), ['b', 'c']);
  assert.equal(v.finalizedTuple.hash, fx.hash.toLowerCase());
  assert.match(v.reasons.join(' '), /finalized quorum: b\+c|finalized quorum: c\+b/);
});

test('FQ-C2 rogue + only one honest (no tuple quorum) => UNVERIFIED, never rogue height', async () => {
  const v = await live(rpc({ finalized: { a: rogueTuple, b: honestTuple } }));
  assert.equal(v.status, Status.UNVERIFIED);
  assert.notEqual(v.blockHeight, rogueTuple.number);
});

test('FQ-D header quorum bound to finalized tuple: same number, different hash/root => REJECTED', async () => {
  const forkHeader = { number: fx.height, hash: '0x' + '44'.repeat(32), stateRoot: '0x' + '55'.repeat(32) };
  const v = await live(rpc({ finalized: { a: honestTuple, b: honestTuple, c: honestTuple },
    header: forkHeader }));
  assert.equal(v.status, Status.REJECTED);
  assert.match(v.reasons.join(' '), /DISAGREES with agreed finalized tuple/);
  // Direct judge: headers matching number but not tuple cannot verify.
  const j = judgeIntegrity({ blockHeight: fx.height,
    finalizedTuple: { height: fx.height, hash: fx.hash, stateRoot: fx.stateRoot, providers: ['a', 'b'] },
    headers: [{ provider: 'a', ...forkHeader }, { provider: 'b', ...forkHeader }],
    claims: [{ provider: 'a', balanceWei: provenBalance }, { provider: 'b', balanceWei: provenBalance }],
    proof: { provider: 'a' }, proven: { ok: true, balanceWei: provenBalance } });
  assert.equal(j.status, Status.REJECTED);
  // Single-provider finalized tuple passed to judge is refused outright.
  const j2 = judgeIntegrity({ blockHeight: fx.height,
    finalizedTuple: { height: fx.height, hash: fx.hash, stateRoot: fx.stateRoot, providers: ['a'] },
    headers: [{ provider: 'a', ...honestTuple }, { provider: 'b', ...honestTuple }],
    claims: [{ provider: 'a', balanceWei: provenBalance }, { provider: 'b', balanceWei: provenBalance }],
    proof: { provider: 'a' }, proven: { ok: true, balanceWei: provenBalance } });
  assert.equal(j2.status, Status.UNVERIFIED);
});

test('FQ-E valid balance + token balance still VERIFIED with finalized quorum', async () => {
  const v = await live(rpc({ finalized: { a: honestTuple, b: honestTuple, c: honestTuple } }));
  assert.equal(v.status, Status.VERIFIED);
  assert.equal(v.provenBalanceWei, provenBalance);
  const tTuple = { number: tfx.height, hash: tfx.hash, stateRoot: tfx.stateRoot };
  const tv = await verifyTokenBalanceLive({
    rpcFn: rpc({ finalized: { a: tTuple, b: tTuple, c: tTuple }, header: tTuple }),
    providers, proofProvider: providers[0], token: tfx.token, holder: tfx.holder, slotIndex: 1,
    encodeBalanceOf: () => '0x70a08231', decodeBalanceOf: (d) => BigInt(d), proofRetries: 0 });
  assert.equal(tv.status, Status.VERIFIED);
  assert.equal(tv.provenBalanceWei, tokenBalance);
});
