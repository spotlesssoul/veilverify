// Deep whole-audit regressions: guard field precedence, DNS Resolver,
// embedded MPT node splice, malformed claims, finalized-tuple quorum.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';
import net from 'node:net';
import dns from 'node:dns';
import { keccak256, encodeAbiParameters } from 'viem';
import { hostsOfArgs, installGuard, armGuard } from '../src/guard.mjs';

test('guard: hostname+host both checked (no localhost disguise)', () => {
  const hosts = hostsOfArgs([{ host: '127.0.0.2', hostname: 'localhost', port: 443 }]);
  assert.ok(hosts.includes('127.0.0.2') && hosts.includes('localhost'), JSON.stringify(hosts));
});

test('guard armed: dns.Resolver blocked', async () => {
  installGuard({ allowLoopback: true });
  armGuard([]);
  const r = new dns.Resolver();
  assert.throws(() => r.setServers(['127.0.0.2']), /GUARD_BLOCKED/);
  await assert.rejects(async () => {
    await new Promise((resolve, reject) => r.resolveTxt('x.example.com', (e, v) => e ? reject(e) : resolve(v)));
  }, /GUARD_BLOCKED/);
  assert.throws(() => net.connect({ host: '127.0.0.2', hostname: 'localhost', port: 9 }), /GUARD_BLOCKED/);
});

function siteCtx() {
  const site = readFileSync(new URL('../site/index.html', import.meta.url), 'utf8');
  const start = site.indexOf('const hexOf=');
  const end = site.indexOf('function provenBalance()');
  const ctx = vm.createContext({
    keccak: (bytes) => [...Buffer.from(keccak256(Uint8Array.from(bytes)).slice(2), 'hex')],
    fx: {},
  });
  vm.runInContext(site.slice(start, end) + '\n;globalThis.__vp = verifyProofKey; globalThis.__rlp = rlp;', ctx);
  return ctx;
}

test('browser MPT: embedded node content is committed, splice rejected', () => {
  // Build a branch whose child is an embedded leaf (list reference).
  // RLP encode helpers minimal:
  const encStr = (b) => b.length === 1 && b[0] < 0x80 ? b : [0x80 + b.length, ...b];
  const encList = (items) => { const body = items.flat(); return body.length < 56 ? [0xc0 + body.length, ...body] : [0xf7 + 1, body.length, ...body]; };
  // leaf: path compact flag 2 (even leaf) + remaining nibbles [1,2] => 0x20 0x12 ; value 0x2a
  const leaf = encList([encStr([0x31]), encStr([0x2a])]);
  const branchItems = Array.from({ length: 17 }, () => [0x80]);
  branchItems[0] = leaf; // embedded at nibble 0
  const branch = encList(branchItems);
  const root = keccak256(Uint8Array.from(branch));
  const ctx = siteCtx();
  const key = Buffer.alloc(32); key[0] = 0x01; key[1] = 0x20; // nibbles 0,1,1,2...
  // key nibbles: 0,1,2,0... leaf path after branch nibble0 expects [1,2]
  const key2 = Buffer.from([0x01]);
  const good = ctx.__vp(root, [...key2], ['0x' + Buffer.from(branch).toString('hex')]);
  assert.equal(good.ok, true, JSON.stringify(good));
  // splice: extra fabricated leaf element must not be consumed/trusted
  const evilLeaf = encList([encStr([0x31]), encStr([0x63])]);
  const spliced = ctx.__vp(root, [...key2], ['0x' + Buffer.from(branch).toString('hex'), '0x' + Buffer.from(evilLeaf).toString('hex')]);
  assert.equal(spliced.ok, true);
  assert.equal(Buffer.from(spliced.value).toString('hex'), '2a', 'embedded value wins, splice ignored');
});
