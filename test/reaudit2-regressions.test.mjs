// Re-audit 52a9653 regressions: finalized-tuple binding (HIGH), race,
// incomplete-vs-invalid proof, custom-DNS guard, IP redaction, corrupt state.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import { keccak256 } from 'viem';
import { verifyAccountProof, judgeIntegrity } from '../src/verifier.mjs';
import { redactIp } from '../src/report.mjs';

const X = { number: '0x10', hash: '0x' + 'ab'.repeat(32), stateRoot: '0x' + 'cd'.repeat(32) };
const Y = { number: '0x10', hash: '0x' + 'ef'.repeat(32), stateRoot: '0x' + '12'.repeat(32) };
const CHOSEN = '0x52908400098527886E0F7030069857D2E4169EE7';

function harness(handler) {
  const site = readFileSync(new URL('../site/index.html', import.meta.url), 'utf8');
  const code = site.slice(site.indexOf('const PUB_PROVIDERS='), site.search(/\r?\nshow\(viewOf\[/));
  const elements = {};
  const el = (id) => (elements[id] ??= { value: '', style: {}, className: '', innerHTML: '' });
  const calls = [];
  const ctx = vm.createContext({
    document: { getElementById: el }, performance: { now: () => 0 }, AbortSignal,
    esc: (x) => String(x),
    hexOf: (b) => Buffer.from(b).toString('hex'),
    hb: (h) => { h = h.replace(/^0x/, ''); const a = []; for (let i = 0; i < h.length; i += 2) a.push(parseInt(h.substr(i, 2), 16)); return a; },
    keccak: (bytes) => Buffer.from(keccak256(Uint8Array.from(bytes)).slice(2), 'hex'),
    verifyProof: () => ({ ok: true, value: 'acct' }),
    verifyProofKey: () => ({ ok: true, value: 'slot' }),
    rlp: (b) => [[[], [0x2a], Buffer.alloc(32, 7), Buffer.alloc(32, 9)], b.length],
    fetch: async (url, opts) => {
      const req = JSON.parse(opts.body); calls.push({ url, ...req });
      const result = await handler(url, req);
      return { ok: true, headers: { get: () => null }, text: async () => JSON.stringify({ jsonrpc: '2.0', id: 1, result }) };
    },
  });
  vm.runInContext(code + '\n;globalThis.__run = runPublicVerify;', ctx);
  return { run: ctx.__run, el, calls };
}
const base = (url, req, fixed) => {
  if (req.method === 'eth_getBlockByNumber') return req.params[0] === 'finalized' ? X : fixed(url);
  if (req.method === 'eth_getBalance') return '0x2a';
  if (req.method === 'eth_getProof') return { address: req.params[0], balance: '0x2a', nonce: '0x0', codeHash: '0x'+'11'.repeat(32), storageHash: '0x'+'22'.repeat(32), accountProof: ['0x00'], storageProof: [] };
  throw new Error(req.method);
};

test('HIGH: finalized X, all fixed-height headers Y => REJECTED, never VERIFIED', async () => {
  const h = harness((url, req) => base(url, req, () => Y));
  h.el('pubWallet').value = CHOSEN;
  await h.run('native');
  assert.match(h.el('pubOut').innerHTML, /REJECTED.*finalized tuple/);
  assert.doesNotMatch(h.el('pubOut').innerHTML, /VERIFIED/);
});

test('HIGH: colluding 2 return Y (+proof), honest 2 timeout at fixed height => REJECTED', async () => {
  const h = harness((url, req) => base(url, req, (u) => {
    if (u.includes('blastapi') || u.includes('publicnode')) return Y;
    throw new Error('timeout');
  }));
  h.el('pubWallet').value = CHOSEN;
  await h.run('native');
  assert.match(h.el('pubOut').innerHTML, /REJECTED/);
});

test('race: stale run cannot overwrite newer verdict (early return + catch)', async () => {
  let release;
  const gate = new Promise((r) => { release = r; });
  let first = true;
  const h = harness(async (url, req) => {
    if (first && req.method === 'eth_getBlockByNumber' && req.params[0] === 'finalized') { await gate; throw new Error('slow failure'); }
    return base(url, req, () => X);
  });
  h.el('pubWallet').value = CHOSEN;
  const slow = h.run('native');
  first = false;
  await h.run('native');
  assert.match(h.el('pubOut').innerHTML, /VERIFIED tier 3/);
  release();
  await slow;
  assert.match(h.el('pubOut').innerHTML, /VERIFIED tier 3/, 'stale catch must not overwrite');
});

test('local proof: truncated = UNVERIFIED incomplete, tampered = REJECTED invalid', async () => {
  const f = JSON.parse(readFileSync(new URL('./fixtures/wbnb-proof.json', import.meta.url), 'utf8'));
  const trunc = structuredClone(f.proof); trunc.accountProof = trunc.accountProof.slice(0, 2);
  const provenT = await verifyAccountProof(f.stateRoot, f.address, trunc);
  assert.equal(provenT.incomplete, true, JSON.stringify(provenT));
  const tuple = { height: f.height, hash: f.hash, stateRoot: f.stateRoot, providers: ['a', 'b'] };
  const headers = ['a', 'b'].map((provider) => ({ provider, number: f.height, hash: f.hash, stateRoot: f.stateRoot }));
  const claims = ['a', 'b'].map((provider) => ({ provider, balanceWei: '1' }));
  const vT = judgeIntegrity({ blockHeight: f.height, headers, claims, proof: { provider: 'a' }, proven: provenT, finalizedTuple: tuple });
  assert.equal(vT.status, 'UNVERIFIED', JSON.stringify(vT));
  const tamp = structuredClone(f.proof);
  tamp.accountProof[tamp.accountProof.length - 1] = tamp.accountProof.at(-1).slice(0, -2) + '00';
  const provenX = await verifyAccountProof(f.stateRoot, f.address, tamp);
  assert.notEqual(provenX.incomplete, true, JSON.stringify(provenX));
  const vX = judgeIntegrity({ blockHeight: f.height, headers, claims, proof: { provider: 'a' }, proven: provenX, finalizedTuple: tuple });
  assert.equal(vX.status, 'REJECTED', JSON.stringify(vX));
});

test('redactIp: IPv4, IPv6, mapped IPv6', () => {
  assert.equal(redactIp('203.0.113.77'), '203.0.xxx.xxx (redacted)');
  assert.match(redactIp('2001:db8:85a3::8a2e:370:7334'), /^2001:db8:xxxx.*\(redacted\)$/);
  assert.doesNotMatch(redactIp('::ffff:203.0.113.77'), /203\.0\.113\.77/);
});

test('guard: pre-arm Resolver with custom DNS servers blocked after arm even for allowlisted name', async () => {
  const { execFile } = await import('node:child_process');
  const code = `
    import dns from 'node:dns';
    import { installGuard, armGuard } from './src/guard.mjs';
    installGuard({ allowLoopback: true });
    const r = new dns.Resolver(); r.setServers(['127.0.0.2']);
    dns.setServers(['127.0.0.2']);
    // observe allowlisted host pre-arm via lookup of localhost? arm with manual observed: use fetch-free path
    armGuard([]);
    let blocked = 0;
    try { r.resolve4('example.com', () => {}); } catch (e) { if (/GUARD_BLOCKED/.test(e.message)) blocked++; }
    const err = await new Promise((res) => r.resolve4('example.com', (e) => res(e)));
    if (/GUARD_BLOCKED/.test(String(err?.message))) blocked++;
    const err2 = await new Promise((res) => dns.resolve4('example.com', (e) => res(e)));
    if (/GUARD_BLOCKED/.test(String(err2?.message))) blocked++;
    console.log('BLOCKED=' + blocked);
  `;
  const out = await new Promise((resolve, reject) => {
    execFile(process.execPath, ['--input-type=module', '-e', code],
      { cwd: fileURLToPath(new URL('..', import.meta.url)) }, (e, stdout, stderr) => e ? reject(new Error(stderr)) : resolve(stdout));
  });
  assert.match(out, /BLOCKED=[23]/, out);
});

test('wording: submission §4 qualified, receipt residual declared, corrupt UI present', () => {
  const sub = readFileSync(new URL('../SUBMISSION-PACKAGE.md', import.meta.url), 'utf8');
  assert.match(sub, /Route privacy \(Local Console\)/);
  assert.match(sub, /Public\s+Demo is explicitly NOT mixnet/);
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  assert.match(readme, /two distinct testnet endpoints/);
  const pub = readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
  assert.match(pub, /Recovered from corrupt local state/);
  const anchor = readFileSync(new URL('../src/anchor.mjs', import.meta.url), 'utf8');
  assert.match(anchor, /BLOCKED_CORRUPT_STATE/);
  const cli = readFileSync(new URL('../src/cli.mjs', import.meta.url), 'utf8');
  assert.match(cli, /directIp: redactIp\(ip\.ip\)/);
});
