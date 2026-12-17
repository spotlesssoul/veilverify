// Audit round 3 regressions (friend re-audit of commit 593fb3a):
// VV-09 DOM XSS via provider blockHeight, VV-08 fetch redirect per-hop,
// VV-03 DNS table-driven coverage, block-context validation,
// VV-14 generic RPC raw-transaction gate, VV-10 CSP nonce.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import dns from 'node:dns';
import { installGuard, armGuard } from '../src/guard.mjs';
import { verifyBalanceLive, judgeIntegrity, isQuantity, validateProofContext, Status } from '../src/verifier.mjs';
import { DEFAULT_POLICY, checkRpc } from '../src/policy.mjs';
import { transport } from '../src/transport.mjs';
import { cspHeader, makeCspNonce } from '../src/server-security.mjs';
import { privateKeyToAccount } from 'viem/accounts';

const fx = JSON.parse(readFileSync(new URL('./fixtures/wbnb-proof.json', import.meta.url), 'utf8'));
const provenBalance = BigInt(fx.proof.balance).toString();
const providers = ['a', 'b', 'c'].map((n) => ({ name: n, url: `https://${n}.example` }));
const PAYLOAD = '<img src=x onerror="globalThis.__xss=1">';

// ---- VV-09: malicious provider values never reach verdict/UI ----
test('VV-09 quantity validation rejects markup and non-canonical forms', () => {
  assert.equal(isQuantity('0x0'), true);
  assert.equal(isQuantity('0x8540b4a'), true);
  for (const bad of [PAYLOAD, '0x', '0x00', '0x01', '123', '', null, 123, '0xZZ']) {
    assert.equal(isQuantity(bad), false, String(bad));
  }
});

test('VV-09 malicious finalized block number => UNVERIFIED, payload not propagated', async () => {
  const rpcFn = async (url, method) => {
    if (method === 'eth_getBlockByNumber') return { result: { number: PAYLOAD, hash: fx.hash, stateRoot: fx.stateRoot }, ms: 1 };
    if (method === 'eth_getBalance') return { result: '0x' + BigInt(provenBalance).toString(16), ms: 1 };
    if (method === 'eth_getProof') return { result: fx.proof, ms: 1 };
    throw new Error('unexpected');
  };
  const v = await verifyBalanceLive({ rpcFn, providers, proofProvider: providers[0], address: fx.address, proofRetries: 0 });
  assert.equal(v.status, Status.UNVERIFIED);
  assert.ok(!JSON.stringify(v).includes('onerror'), 'payload must not appear in verdict object');
});

test('VV-09 judgeIntegrity refuses non-quantity blockHeight', () => {
  const v = judgeIntegrity({ blockHeight: PAYLOAD, headers: [], claims: [], proof: null, proven: null });
  assert.equal(v.status, Status.UNVERIFIED);
  assert.equal(v.blockHeight, undefined);
});

test('VV-09 dashboard escapes verdict fields and carries CSP nonce placeholders', () => {
  const html = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
  assert.match(html, /block \$\{esc\(j\.blockHeight/);
  assert.ok(!html.includes('block ${j.blockHeight'), 'unescaped blockHeight interpolation remains');
  assert.match(html, /<script nonce="__VEILVERIFY_CSP_NONCE__">/);
  assert.match(html, /<style nonce="__VEILVERIFY_CSP_NONCE__">/);
});

test('VV-10 CSP blocks inline handlers / foreign origins, allows nonced UI', () => {
  const nonce = makeCspNonce();
  const csp = cspHeader(nonce);
  assert.ok(csp.includes(`script-src 'nonce-${nonce}'`));
  assert.ok(!csp.includes("script-src 'unsafe-inline'"));
  assert.ok(csp.includes("default-src 'none'"));
  assert.ok(csp.includes("connect-src 'self'"));
  assert.ok(csp.includes("frame-ancestors 'none'"));
});

// ---- Block context ----
test('block context: header number mismatch cannot anchor VERIFIED', async () => {
  const rpcFn = async (url, method, params) => {
    if (method === 'eth_getBlockByNumber' && params[0] === 'finalized') {
      return { result: { number: fx.height, hash: fx.hash, stateRoot: fx.stateRoot }, ms: 1 };
    }
    if (method === 'eth_getBlockByNumber') {
      // Header for a DIFFERENT height with same hash/root claims.
      return { result: { number: '0x1', hash: fx.hash, stateRoot: fx.stateRoot }, ms: 1 };
    }
    if (method === 'eth_getBalance') return { result: '0x' + BigInt(provenBalance).toString(16), ms: 1 };
    if (method === 'eth_getProof') return { result: fx.proof, ms: 1 };
    throw new Error('unexpected');
  };
  const v = await verifyBalanceLive({ rpcFn, providers, proofProvider: providers[0], address: fx.address, proofRetries: 0 });
  assert.notEqual(v.status, Status.VERIFIED);
  assert.equal(v.providerRoles.proof, 'a');
});

test('block context: proof for wrong address / malformed fields rejected', () => {
  assert.equal(validateProofContext(fx.proof, { address: fx.address, storageKeys: [], height: fx.height }).ok, true);
  assert.equal(validateProofContext({ ...fx.proof, address: '0x' + '11'.repeat(20) },
    { address: fx.address, storageKeys: [], height: fx.height }).ok, false);
  assert.equal(validateProofContext({ ...fx.proof, balance: PAYLOAD },
    { address: fx.address, storageKeys: [], height: fx.height }).ok, false);
  assert.equal(validateProofContext({ ...fx.proof, accountProof: ['not-hex'] },
    { address: fx.address, storageKeys: [], height: fx.height }).ok, false);
});

// ---- VV-14: generic RPC cannot send raw transactions ----
test('VV-14 generic RPC raw-tx rejected at policy and transport layers', async () => {
  assert.equal(DEFAULT_POLICY.allowedMethods.includes('eth_sendRawTransaction'), false);
  assert.equal(checkRpc(DEFAULT_POLICY, { method: 'eth_sendRawTransaction', host: 'bsc-testnet-rpc.publicnode.com' }).allow, false);
  await assert.rejects(
    () => transport.rpc('https://bsc-testnet-rpc.publicnode.com', 'eth_sendRawTransaction', ['0xdead']),
    /POLICY_REJECTED.*signing boundary/);
  await assert.rejects(
    () => transport.rpcBatch('https://bsc-testnet-rpc.publicnode.com',
      [{ method: 'eth_sendRawTransaction', params: ['0xdead'] }]),
    /POLICY_REJECTED/);
});

test('VV-14 sendSignedTransaction decodes and enforces expected tx + policy', async () => {
  const account = privateKeyToAccount('0x' + '11'.repeat(32)); // test key only
  const to = '0x000000000000000000000000000000000000dEaD';
  const signed = await account.signTransaction({ to, value: 1000n, nonce: 0, gas: 21000n, gasPrice: 1000000000n, chainId: 97, type: 'legacy' });
  const url = 'https://bsc-testnet-rpc.publicnode.com';
  // No expected context -> rejected before any network.
  await assert.rejects(() => transport.sendSignedTransaction(url, signed, {}), /POLICY_REJECTED/);
  // Destination mismatch -> rejected.
  await assert.rejects(() => transport.sendSignedTransaction(url, signed,
    { expected: { chainId: 97, to: '0x' + '22'.repeat(20), valueWei: '1000', data: '0x' } }), /destination != expected/);
  // Value mismatch -> rejected.
  await assert.rejects(() => transport.sendSignedTransaction(url, signed,
    { expected: { chainId: 97, to, valueWei: '999999', data: '0x' } }), /value != expected/);
  // Exact match passes policy gate, then fails closed (tunnel not ready in tests).
  await assert.rejects(() => transport.sendSignedTransaction(url, signed,
    { expected: { chainId: 97, to, valueWei: '1000', data: '0x' } }), /TRANSPORT_NOT_READY/);
});

// ---- VV-08 + VV-03: guard armed in this process ----
installGuard({ allowLoopback: true });
armGuard([]);

test('VV-03 every dns resolve* callback+promises variant blocked when armed', async () => {
  const fns = ['resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCaa', 'resolveCname',
    'resolveMx', 'resolveNaptr', 'resolveNs', 'resolvePtr', 'resolveSoa', 'resolveSrv', 'resolveTxt', 'reverse'];
  for (const fn of fns) {
    if (typeof dns[fn] === 'function') {
      const err = await new Promise((r) => dns[fn]('example.com', (e) => r(e)));
      assert.match(String(err?.message), /GUARD_BLOCKED/, `dns.${fn} callback not blocked`);
    }
    if (typeof dns.promises?.[fn] === 'function') {
      await assert.rejects(() => dns.promises[fn]('example.com'), /GUARD_BLOCKED/, `dns.promises.${fn} not blocked`);
    }
  }
  const err = await new Promise((r) => dns.lookup('example.com', (e) => r(e)));
  assert.match(String(err?.message), /GUARD_BLOCKED/);
  await assert.rejects(() => dns.promises.lookup('example.com'), /GUARD_BLOCKED/);
});

test('VV-08 fetch redirect to non-allowlisted host blocked per-hop, 0 external hits', () => {
  // Child process with proxy env stripped: this sandbox forces an egress
  // proxy via NODE_USE_ENV_PROXY, which would mask direct loopback fetch.
  const script = `
    import http from 'node:http';
    import { installGuard, armGuard } from ${JSON.stringify(new URL('../src/guard.mjs', import.meta.url).href)};
    let hitsB = 0, hitsA = 0;
    const B = http.createServer((q, r) => { hitsB++; r.end('external'); });
    await new Promise((r) => B.listen(0, '127.0.0.2', r));
    const A = http.createServer((q, r) => {
      hitsA++;
      if (q.url === '/redir-ext') { r.writeHead(302, { Location: 'http://127.0.0.2:' + B.address().port + '/evil' }); r.end(); }
      else if (q.url === '/redir-loop') { r.writeHead(302, { Location: '/ok' }); r.end(); }
      else r.end('ok');
    });
    await new Promise((r) => A.listen(0, '127.0.0.1', r));
    installGuard({ allowLoopback: true }); armGuard([]);
    const base = 'http://127.0.0.1:' + A.address().port;
    let extError = '';
    try { await fetch(base + '/redir-ext'); } catch (e) { extError = String(e.message); }
    const okRes = await fetch(base + '/redir-loop');
    const okBody = await okRes.text();
    console.log(JSON.stringify({ hitsA, hitsB, extError, okStatus: okRes.status, okBody }));
    A.close(); B.close();
  `;
  const env = { ...process.env };
  for (const k of Object.keys(env)) if (/proxy/i.test(k)) delete env[k];
  const out = spawnSync(process.execPath, ['--input-type=module', '-e', script],
    { encoding: 'utf8', env, timeout: 30000 });
  assert.equal(out.status, 0, out.stderr);
  const r = JSON.parse(out.stdout.trim().split('\n').pop());
  assert.equal(r.hitsB, 0, 'redirect target must receive zero hits');
  assert.match(r.extError, /GUARD_BLOCKED/);
  assert.equal(r.okStatus, 200);
  assert.equal(r.okBody, 'ok'); // allowlisted (loopback) redirect still followed
});
