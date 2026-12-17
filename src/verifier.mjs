// Response-integrity verifier — the differentiation core.
//
// "Nym protects the route. This verifies the integrity of what comes back."
//
// Verification tiers (strongest last):
//   T1  Multi-provider comparison at the SAME fixed block height.
//       Agreement alone never proves truth (shared upstream possible).
//   T2  Same block-hash context: independent providers must agree on the
//       header (hash + stateRoot) at that height. Disagreement => REJECT.
//   T3  eth_getProof (EIP-1186) verified locally against the agreed
//       stateRoot. The proven balance is compared to every claimed balance.
//       Claim != proven => REJECT (lying/manipulated provider caught).
//   --  Proof unavailable or provider independence insufficient =>
//       UNVERIFIED. Never silently downgrade to "verified".
//
// Honest limit: a proof proves "this balance is correct against THIS
// stateRoot". Trust in the stateRoot comes from independent header
// agreement + BSC finality, not from the proof itself. A single consistent
// liar supplying both header and proof is mitigated by T2, not eliminated;
// residual shared-upstream/collusion risk is declared.
import { verifyMerkleProof } from '@ethereumjs/mpt';
import { RLP } from '@ethereumjs/rlp';
import { hexToBytes, bytesToHex } from '@ethereumjs/util';
import { keccak256 } from 'viem';
import { HEADER_TIMEOUT_MS, CLAIM_TIMEOUT_MS, PROOF_TIMEOUT_MS, PROOF_RETRIES } from './config.mjs';

export const Status = { VERIFIED: 'VERIFIED', UNVERIFIED: 'UNVERIFIED', REJECTED: 'REJECTED' };

/**
 * Provider-field validation (VV-09 + block context). Every value a
 * provider returns is untrusted input: quantities must be canonical
 * JSON-RPC hex quantities (0x0, or 0x + hex without leading zeros),
 * hashes 32-byte hex, addresses 20-byte hex. Anything else is treated
 * as a malformed/error entry, never propagated into verdicts or the UI
 * (an unvalidated blockHeight once flowed into dashboard innerHTML).
 */
export const QUANTITY_RE = /^0x(0|[1-9a-fA-F][0-9a-fA-F]*)$/;
export const HEX64_RE = /^0x[0-9a-fA-F]{64}$/;
export const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
export const isQuantity = (v) => typeof v === 'string' && QUANTITY_RE.test(v);
export const isHex64 = (v) => typeof v === 'string' && HEX64_RE.test(v);
export const isAddress = (v) => typeof v === 'string' && ADDRESS_RE.test(v);
const isHexData = (v) => typeof v === 'string' && /^0x([0-9a-fA-F]{2})*$/.test(v);
const normQ = (v) => '0x' + BigInt(v).toString(16);

function bigintFromBytes(b) {
  return b.length ? BigInt(bytesToHex(b)) : 0n;
}


/** Classify proof failure: exhausted/incomplete (nodes ran out before a
 *  hash mismatch) is UNAVAILABLE => UNVERIFIED, not a lying-provider
 *  REJECT. A node whose hash does not match its parent/root is INVALID. */
export function proofIncomplete(reason) {
  return /empty|pruned|exhausted|incomplete|missing|not fetched|unavailable/i.test(String(reason ?? ''));
}
function classifyMpt(root, keyBytes, nodes) {
  // Walk like Public Demo verifyProofKey to distinguish exhausted vs mismatch.
  try {
    const nib = []; keyBytes.forEach((x) => nib.push(x >> 4, x & 15));
    let expected = hexToBytes(root), idx = 0, ni = 0;
    while (true) {
      let node;
      if (Array.isArray(expected)) node = expected;
      else {
        if (ni >= nodes.length) return 'incomplete';
        const nb = hexToBytes(nodes[ni++]);
        if (expected.length !== 32 || keccak256(nb) !== bytesToHex(expected)) return 'invalid';
        node = RLP.decode(nb);
      }
      if (!Array.isArray(node)) return 'invalid';
      if (node.length === 17) {
        if (idx >= nib.length) return 'complete';
        expected = node[nib[idx++]];
        if (expected instanceof Uint8Array && !expected.length) return 'complete';
        if (Array.isArray(expected)) continue;
      } else if (node.length === 2) {
        const path = node[0]; if (!(path instanceof Uint8Array) || !path.length) return 'invalid';
        const flag = path[0] >> 4; const pn = [];
        path.forEach((x, i) => { if (i === 0) { if (flag % 2) pn.push(x & 15); } else pn.push(x >> 4, x & 15); });
        if (pn.some((v, i) => nib[idx + i] !== v)) return 'complete';
        idx += pn.length;
        if (flag >= 2) return 'complete';
        expected = node[1];
      } else return 'invalid';
    }
  } catch { return 'invalid'; }
}

/** Verify an EIP-1186 account proof against a stateRoot. Pure/local. */
export async function verifyAccountProof(stateRoot, address, proof) {
  if (!proof || !Array.isArray(proof.accountProof) || proof.accountProof.length === 0) {
    return { ok: false, incomplete: true, reason: 'empty accountProof (pruned node or method unsupported)' };
  }
  let val;
  try {
    val = await verifyMerkleProof(hexToBytes(address), proof.accountProof.map(hexToBytes),
      { root: hexToBytes(stateRoot), useKeyHashing: true });
  } catch (e) {
    const cls = classifyMpt(stateRoot, hexToBytes(keccak256(hexToBytes(address))), proof.accountProof);
    return { ok: false, incomplete: cls === 'incomplete',
      reason: cls === 'incomplete' ? 'proof incomplete (exhausted before reaching account; unavailable, not invalid)'
        : `MPT verification failed: ${String(e.message ?? e).slice(0, 160)}` };
  }
  // Valid absence proof: account does not exist at this stateRoot => 0.
  // (verifyMerkleProof throws on an INVALID proof; null = proven absence.)
  if (!val) return { ok: true, absence: true, nonce: '0', balanceWei: '0',
    storageRoot: '0x' + '00'.repeat(32), codeHash: '0x' + '00'.repeat(32) };
  let fields;
  try { fields = RLP.decode(val); } catch { return { ok: false, reason: 'account RLP decode failed' }; }
  if (!Array.isArray(fields) || fields.length !== 4 || fields.some((f) => !(f instanceof Uint8Array))
      || fields[2].length !== 32 || fields[3].length !== 32 || fields[0].length > 32 || fields[1].length > 32) {
    return { ok: false, reason: 'malformed account fields in proof' };
  }
  const [nonce, balance, storageRoot, codeHash] = fields;
  return {
    ok: true,
    nonce: bigintFromBytes(nonce).toString(),
    balanceWei: bigintFromBytes(balance).toString(),
    storageRoot: bytesToHex(storageRoot),
    codeHash: bytesToHex(codeHash),
  };
}

/** Verify a storage-slot proof against a proven storageRoot. */
export async function verifyStorageProof(storageRoot, slot, storageProofEntry) {
  if (!storageProofEntry?.proof?.length) return { ok: false, incomplete: true, reason: 'empty storage proof' };
  try {
    const val = await verifyMerkleProof(hexToBytes(slot), storageProofEntry.proof.map(hexToBytes),
      { root: hexToBytes(storageRoot), useKeyHashing: true });
    // verifyMerkleProof throws on an invalid proof; a null value with no
    // throw is a valid ABSENCE proof (slot value is zero).
    if (!val) return { ok: true, provenValue: '0x0', provenValueWei: '0', absence: true };
    // Proven value is RLP-encoded; RPC claim is raw. Decode for comparison.
    let proven = bytesToHex(val);
    try { const dec = RLP.decode(val); if (dec instanceof Uint8Array) proven = bytesToHex(dec); } catch { /* keep raw */ }
    return { ok: true, provenValue: proven, provenValueWei: BigInt(proven === '0x' ? '0x0' : proven).toString() };
  } catch (e) {
    const cls = classifyMpt(storageRoot, hexToBytes(keccak256(hexToBytes(slot))), storageProofEntry.proof);
    return { ok: false, incomplete: cls === 'incomplete',
      reason: cls === 'incomplete' ? 'storage proof incomplete (exhausted; unavailable, not invalid)'
        : `storage MPT verification failed: ${String(e.message ?? e).slice(0, 160)}` };
  }
}

export function isFinalizedTuple(t) {
  return !!t && isQuantity(t.height) && isHex64(t.hash) && isHex64(t.stateRoot)
    && Array.isArray(t.providers) && new Set(t.providers).size >= 2;
}
function validHeaders(headers, blockHeight = null, finalizedTuple = null) {
  // Final hardening P0: fixed-height context must be PROVEN, not assumed.
  // blockHeight must be a valid quantity and every header counted in
  // quorum must carry a valid `number` exactly equal (numerically) to it.
  // Missing/invalid/mismatched number => header excluded, fail-closed.
  // Final patch: when a finalized tuple is supplied (always, in live
  // paths), headers must ALSO match its hash+stateRoot exactly — the
  // header quorum is bound to the agreed finalized tuple, not merely
  // to a block number a single provider chose.
  if (!isQuantity(blockHeight)) return [];
  if (finalizedTuple != null && (!isFinalizedTuple(finalizedTuple)
      || normQ(finalizedTuple.height) !== normQ(blockHeight))) return [];
  const byProvider = new Map();
  for (const h of headers ?? []) {
    if (!h || typeof h.provider !== 'string' || byProvider.has(h.provider)) continue;
    if (!isHex64(h.hash) || !isHex64(h.stateRoot)) continue;
    if (!isQuantity(h.number)) continue;
    if (normQ(h.number) !== normQ(blockHeight)) continue;
    if (finalizedTuple && (h.hash.toLowerCase() !== finalizedTuple.hash.toLowerCase()
        || h.stateRoot.toLowerCase() !== finalizedTuple.stateRoot.toLowerCase())) continue;
    byProvider.set(h.provider, h);
  }
  return [...byProvider.values()];
}
function tupleMismatch(headers, blockHeight, finalizedTuple) {
  if (!finalizedTuple) return null;
  const seen = new Set();
  for (const h of headers ?? []) {
    if (!h || typeof h.provider !== 'string' || seen.has(h.provider)) continue;
    seen.add(h.provider);
    if (!isHex64(h.hash) || !isHex64(h.stateRoot) || !isQuantity(h.number)) continue;
    if (normQ(h.number) !== normQ(blockHeight)) continue;
    if (h.hash.toLowerCase() !== finalizedTuple.hash.toLowerCase()
        || h.stateRoot.toLowerCase() !== finalizedTuple.stateRoot.toLowerCase()) return h;
  }
  return null;
}

function validClaims(claims) {
  const byProvider = new Map();
  for (const c of claims ?? []) {
    if (!c || typeof c.provider !== 'string' || c.balanceWei == null || byProvider.has(c.provider)) continue;
    try { const v = BigInt(c.balanceWei); if (v < 0n) continue;
      byProvider.set(c.provider, { ...c, balanceWei: v.toString() }); } catch { /* malformed claim = error entry */ }
  }
  return [...byProvider.values()];
}

/**
 * Tier logic over already-fetched data (pure; unit-testable, judge-falsifiable).
 * Input:
 *   headers: [{provider, hash, stateRoot} | {provider, error}]
 *   claims:  [{provider, balanceWei} | {provider, error}]  (same block height)
 *   proof:   {provider, data} | {provider, error} | null
 *   proven:  result of verifyAccountProof | null
 */
export function judgeIntegrity({ blockHeight, headers, claims, proof, proven, finalizedTuple = null }) {
  if (!isQuantity(blockHeight)) return { status: Status.UNVERIFIED, tier: 0,
    reasons: ['invalid block height (not a JSON-RPC quantity) — refusing to judge'] };
  if (finalizedTuple != null && !isFinalizedTuple(finalizedTuple)) {
    return { status: Status.UNVERIFIED, tier: 0, blockHeight,
      reasons: ['finalized quorum not established (>=2 distinct providers must agree on number+hash+stateRoot) — refusing to judge'] };
  }
  const reasons = finalizedTuple
    ? [`finalized quorum: ${[...new Set(finalizedTuple.providers)].join('+')} agree on number+hash+stateRoot`] : [];
  const goodHeaders = validHeaders(headers, blockHeight, finalizedTuple);
  const fork = tupleMismatch(headers, blockHeight, finalizedTuple);
  if (fork) return { status: Status.REJECTED, tier: 2, blockHeight,
    reasons: [...reasons, `provider ${fork.provider} header at fixed height DISAGREES with agreed finalized tuple (hash/stateRoot) — fork or lying provider`] };
  // T2: header agreement
  const roots = new Set(goodHeaders.map((h) => h.stateRoot.toLowerCase()));
  const hashes = new Set(goodHeaders.map((h) => h.hash.toLowerCase()));
  if (goodHeaders.length < 2) {
    return { status: Status.UNVERIFIED, tier: 1, blockHeight,
      reasons: [...reasons, `insufficient independent headers (${goodHeaders.length}/2 minimum) — cannot anchor trust`] };
  }
  if (roots.size > 1 || hashes.size > 1) {
    return { status: Status.REJECTED, tier: 2, blockHeight,
      reasons: ['independent providers DISAGREE on block hash/stateRoot at fixed height — fork or lying provider'] };
  }
  reasons.push(`T2 header agreement: ${goodHeaders.length} providers, identical hash+stateRoot`);
  // T1: claim comparison (divergence is a red flag even before proof)
  const goodClaims = validClaims(claims);
  const distinctClaims = new Set(goodClaims.map((c) => BigInt(c.balanceWei).toString()));
  if (distinctClaims.size > 1) reasons.push(`T1 divergence: providers claim ${distinctClaims.size} different balances at same height`);
  else if (goodClaims.length >= 2) reasons.push('T1 agreement: identical claimed balance (necessary, not sufficient)');
  // T3: proof
  if (!proof || proof.error || !proven) {
    return { status: Status.UNVERIFIED, tier: 2, blockHeight,
      reasons: [...reasons, `proof unavailable (${proof?.error ?? 'not fetched'}) — agreement is not truth`] };
  }
  if (!proven.ok) {
    if (proven.incomplete || proofIncomplete(proven.reason)) return { status: Status.UNVERIFIED, tier: 2, blockHeight,
      reasons: [...reasons, `proof incomplete/unavailable against agreed stateRoot: ${proven.reason} — UNVERIFIED, not a lying-provider accusation`] };
    return { status: Status.REJECTED, tier: 3, blockHeight,
      reasons: [...reasons, `proof INVALID against agreed stateRoot: ${proven.reason}`] };
  }
  reasons.push('T3 proof verified locally against agreed stateRoot');
  const liars = goodClaims.filter((c) => BigInt(c.balanceWei).toString() !== proven.balanceWei);
  if (liars.length) {
    return { status: Status.REJECTED, tier: 3, blockHeight, provenBalanceWei: proven.balanceWei,
      reasons: [...reasons, ...liars.map((c) => `provider ${c.provider} claimed ${c.balanceWei} wei != proven ${proven.balanceWei} wei — MANIPULATED/FALSE response rejected`)] };
  }
  if (goodClaims.length < 2) {
    return { status: Status.UNVERIFIED, tier: 3, blockHeight, provenBalanceWei: proven.balanceWei,
      reasons: [...reasons, `only ${goodClaims.length} distinct-provider claim(s) compared to proof (2 minimum) — not VERIFIED`] };
  }
  return { status: Status.VERIFIED, tier: 3, blockHeight, provenBalanceWei: proven.balanceWei, reasons };
}

/**
 * Live verification through an injected RPC function (mixnet transport in
 * product; direct in tests/benchmarks). rpcFn(url, method, params, {timeoutMs})
 * -> {result, ms, bytes}. `manipulate` optionally wraps one provider's claim
 * to simulate a lying provider (Attack Simulation; declared, local only).
 *
 * Milestone 2 hardening: all provider fetches run CONCURRENTLY with
 * per-provider timeouts (headers/claims/proof in parallel once the fixed
 * height is known; finalized-height lookup is a race). Before this, fetches
 * were serial: direct median 21.4s, mixnet integrity 24.3s in milestone 1.
 * A timed-out/failed provider is recorded as an error entry; tier logic
 * decides the verdict. The proof fetch retries on transport error only
 * (BlastAPI socket drops observed) — never on an invalid proof.
 */
export function withTimeout(promise, timeoutMs, label) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`TIMEOUT ${label} after ${timeoutMs}ms`)), timeoutMs);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

const errStr = (e) => String(e?.message ?? e).slice(0, 200);

async function rpcTimed(rpcFn, url, method, params, timeoutMs, label) {
  return withTimeout(Promise.resolve().then(() => rpcFn(url, method, params, { timeoutMs })), timeoutMs, label);
}

/**
 * Finalized quorum (final patch, friend P1): at least TWO DISTINCT
 * providers must agree on the SAME finalized tuple
 * (number + hash + stateRoot). A median/race winner from a single
 * provider is never accepted: one fast or rogue provider must not be
 * able to choose an unfinalized block that later header agreement then
 * rubber-stamps. No quorum => null => caller returns UNVERIFIED
 * (fail-closed, no single-provider fallback). Providers legitimately
 * one finalized block apart get one short retry round to converge;
 * disagreement after that is UNVERIFIED, not a coin flip.
 */
export async function fetchFinalizedQuorum(rpcFn, providers, timeoutMs, graceMs = 1500) {
  const distinct = [...new Map((providers ?? []).map((p) => [p.name, p])).values()];
  if (distinct.length < 2) return null;
  for (let round = 0; round < 2; round++) {
    if (round) await new Promise((r) => setTimeout(r, 300));
    const settled = [];
    let done = 0;
    distinct.forEach((p) => {
      rpcTimed(rpcFn, p.url, 'eth_getBlockByNumber', ['finalized', false], timeoutMs, `${p.name} finalized`)
        .then((h) => {
          if (isQuantity(h?.result?.number) && isHex64(h.result.hash) && isHex64(h.result.stateRoot)) {
            settled.push({ provider: p.name, height: normQ(h.result.number),
              hash: h.result.hash.toLowerCase(), stateRoot: h.result.stateRoot.toLowerCase(), ms: h.ms });
          }
        }, () => {})
        .finally(() => { done++; });
    });
    let quorumAt = null;
    while (done < distinct.length) {
      const byTuple = new Map();
      for (const x of settled) {
        const key = `${x.height}|${x.hash}|${x.stateRoot}`;
        if (!byTuple.has(key)) byTuple.set(key, []);
        byTuple.get(key).push(x);
      }
      const groups = [...byTuple.values()].filter((g) => new Set(g.map((x) => x.provider)).size >= 2)
        .sort((a, b) => (BigInt(b[0].height) > BigInt(a[0].height) ? 1 : -1)); // freshest finalized tuple wins
      // Observed same-height dissent is never ignored (friend audit
      // Medium): a 2-2 finalized split must not become VERIFIED merely
      // because the dissenters later time out at fixed height.
      for (const g of groups) {
        const dissent = settled.filter((x) => x.height === g[0].height
          && (x.hash !== g[0].hash || x.stateRoot !== g[0].stateRoot));
        if (dissent.length) return { dissent: dissent.map((x) => x.provider),
          height: g[0].height, providers: [...new Set(g.map((x) => x.provider))] };
      }
      if (groups.length) {
        if (quorumAt === null) quorumAt = Date.now();
        // Short grace window so a dissenting finalized header arriving
        // just after quorum is observed, not raced past.
        if (Date.now() - quorumAt >= graceMs) {
          const group = groups[0]; const g = group[0];
          return { height: g.height, hash: g.hash, stateRoot: g.stateRoot,
            providers: [...new Set(group.map((x) => x.provider))],
            provider: [...new Set(group.map((x) => x.provider))].join('+'),
            ms: Math.max(...group.map((x) => x.ms ?? 0)), samples: settled.length };
        }
      }
      await new Promise((r) => setTimeout(r, 25));
    }
    // All settled this round without a >=2 tuple agreement: retry once
    // (providers may be one finalized block apart), then fail closed.
    const byTuple = new Map();
    for (const x of settled) {
      const key = `${x.height}|${x.hash}|${x.stateRoot}`;
      if (!byTuple.has(key)) byTuple.set(key, []);
      byTuple.get(key).push(x);
    }
    for (const group of byTuple.values()) {
      if (new Set(group.map((x) => x.provider)).size >= 2) {
        const dissent = settled.filter((x) => x.height === group[0].height
          && (x.hash !== group[0].hash || x.stateRoot !== group[0].stateRoot));
        if (dissent.length) return { dissent: dissent.map((x) => x.provider),
          height: group[0].height, providers: [...new Set(group.map((x) => x.provider))] };
        const g = group[0];
        return { height: g.height, hash: g.hash, stateRoot: g.stateRoot,
          providers: [...new Set(group.map((x) => x.provider))],
          provider: [...new Set(group.map((x) => x.provider))].join('+'),
          ms: Math.max(...group.map((x) => x.ms ?? 0)), samples: settled.length };
      }
    }
  }
  return null;
}

/** Shape/context validation for eth_getProof results (untrusted input). */
export function validateProofContext(data, { address, storageKeys = [], height } = {}) {
  if (!data || typeof data !== 'object') return { ok: false, reason: 'proof result not an object' };
  // Final hardening P1: proof address is mandatory protocol context.
  // Missing/invalid/mismatched => reject before any proof use; never
  // silently substitute the requested address. (No block-height field is
  // required in eth_getProof responses; height binding is via request
  // parameter + agreed header stateRoot at the fixed height.)
  if (!isAddress(data.address)) return { ok: false, reason: 'INVALID_PROOF_ADDRESS' };
  if (!isAddress(address) || data.address.toLowerCase() !== address.toLowerCase()) {
    return { ok: false, reason: 'PROOF_ADDRESS_MISMATCH' };
  }
  if (!isQuantity(data.balance) || !isQuantity(data.nonce)) return { ok: false, reason: 'proof balance/nonce not quantities' };
  if (!isHex64(data.codeHash) || !isHex64(data.storageHash)) return { ok: false, reason: 'proof codeHash/storageHash malformed' };
  if (!Array.isArray(data.accountProof) || !data.accountProof.every(isHexData)) {
    return { ok: false, reason: 'accountProof is not an array of hex nodes' };
  }
  if (!Array.isArray(data.storageProof)) return { ok: false, reason: 'storageProof missing' };
  for (const key of storageKeys) {
    const norm = (k) => typeof k === 'string' && /^0x[0-9a-fA-F]{1,64}$/.test(k)
      ? '0x' + k.slice(2).toLowerCase().padStart(64, '0') : null;
    const entries = data.storageProof.filter((e) => norm(e?.key) === norm(key));
    if (!entries.length) return { ok: false, reason: 'storageProof missing requested slot' };
    if (entries.length > 1) return { ok: false, reason: 'duplicate storageProof entries for requested slot' };
    const entry = entries[0];
    if (!isQuantity(entry.value) || !Array.isArray(entry.proof) || !entry.proof.every(isHexData)) {
      return { ok: false, reason: 'storageProof entry malformed' };
    }
  }
  if (height != null && !isQuantity(height)) return { ok: false, reason: 'proof height context invalid' };
  return { ok: true };
}

async function fetchProof(rpcFn, proofProvider, address, storageKeys, height, timeoutMs, retries) {
  let lastErr = null;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const pr = await rpcTimed(rpcFn, proofProvider.url, 'eth_getProof',
        [address, storageKeys, height], timeoutMs, `${proofProvider.name} proof`);
      const ctx = validateProofContext(pr.result, { address, storageKeys, height });
      if (!ctx.ok) return { provider: proofProvider.name, ms: pr.ms, bytes: pr.bytes ?? null,
        attempts: attempt + 1, error: `malformed proof: ${ctx.reason}`, data: null,
        context: { address, storageKeys, height, provider: proofProvider.name } };
      return { provider: proofProvider.name, ms: pr.ms, bytes: pr.bytes ?? null,
        nodes: pr.result.accountProof.length, attempts: attempt + 1, data: pr.result,
        context: { address, storageKeys, height, provider: proofProvider.name } };
    } catch (e) {
      lastErr = e;
      if (attempt < retries) await new Promise((r) => setTimeout(r, 1000 * (attempt + 1)));
    }
  }
  return { provider: proofProvider.name, error: errStr(lastErr), attempts: retries + 1, data: null };
}


/**
 * Headers + claims for every provider, concurrently. When rpcBatchFn is
 * supplied each provider gets ONE JSON-RPC batch request [header, claim]
 * (all 4 providers verified to support batches 2026-12-17), halving the
 * request count through the mixnet. Per-provider timeout bounds each.
 */
function fetchHeadersAndClaims({ rpcFn, rpcBatchFn, providers, height, claimMethod, claimParams, decodeClaim, manipulate, headerTimeoutMs, claimTimeoutMs }) {
  const timeoutMs = Math.max(headerTimeoutMs, claimTimeoutMs);
  const perProvider = providers.map(async (p) => {
    const manipulated = !!(manipulate && manipulate.provider === p.name);
    const applyManip = (wei) => manipulated ? manipulate.apply(wei) : wei;
    if (rpcBatchFn) {
      try {
        const r = await withTimeout(Promise.resolve().then(() => rpcBatchFn(p.url, [
          { method: 'eth_getBlockByNumber', params: [height, false] },
          { method: claimMethod, params: claimParams },
        ], { timeoutMs })), timeoutMs, `${p.name} batch`);
        const [h, c] = r.results;
        let claim;
        try {
          claim = c?.result != null ? { provider: p.name, balanceWei: applyManip(decodeClaim(c.result)), ms: r.ms, manipulated }
            : { provider: p.name, error: errStr(c?.error ?? 'batch claim missing') };
        } catch (e) { claim = { provider: p.name, error: errStr(e) }; }
        return {
          header: h?.result ? { provider: p.name, number: h.result.number, hash: h.result.hash, stateRoot: h.result.stateRoot, ms: r.ms }
            : { provider: p.name, error: errStr(h?.error ?? 'batch header missing') },
          claim,
        };
      } catch (e) {
        return { header: { provider: p.name, error: errStr(e) }, claim: { provider: p.name, error: errStr(e) } };
      }
    }
    const [header, claim] = await Promise.all([
      (async () => { try {
        const h = await rpcTimed(rpcFn, p.url, 'eth_getBlockByNumber', [height, false], headerTimeoutMs, `${p.name} header`);
        return { provider: p.name, number: h.result?.number, hash: h.result?.hash, stateRoot: h.result?.stateRoot, ms: h.ms };
      } catch (e) { return { provider: p.name, error: errStr(e) }; } })(),
      (async () => { try {
        const c = await rpcTimed(rpcFn, p.url, claimMethod, claimParams, claimTimeoutMs, `${p.name} claim`);
        return { provider: p.name, balanceWei: applyManip(decodeClaim(c.result)), ms: c.ms, manipulated };
      } catch (e) { return { provider: p.name, error: errStr(e) }; } })(),
    ]);
    return { header, claim };
  });
  return perProvider; // array of promises, one per provider (never rejects)
}

/**
 * Quorum collection: wait for the proof plus at least 2 agreeing headers
 * and 2 claims, then a short grace window for stragglers, instead of
 * serializing behind the slowest provider (48.club/BlastAPI batches were
 * measured at 15-20s direct). Providers still pending at cut-off are
 * recorded as excluded errors — the verdict reasons state how many
 * providers actually agreed, so exclusion is never silent trust.
 */
async function collectWithQuorum(pairPromises, providers, proofPromise, { maxWaitMs, graceMs = 1500, finalizedTuple = null }) {
  const settled = new Array(providers.length).fill(null);
  pairPromises.forEach((pr, i) => pr.then((pair) => { settled[i] = pair; }));
  let proofFetch = null;
  proofPromise.then((pf) => { proofFetch = pf; });
  const start = Date.now();
  let quorumAt = null;
  while (Date.now() - start < maxWaitMs) {
    const pairs = settled.filter(Boolean);
    const goodHeaders = pairs.map((x) => x.header).filter((h) => isHex64(h.hash) && isHex64(h.stateRoot)
      && (!finalizedTuple || (isQuantity(h.number) && normQ(h.number) === normQ(finalizedTuple.height)
        && h.hash.toLowerCase() === finalizedTuple.hash.toLowerCase() && h.stateRoot.toLowerCase() === finalizedTuple.stateRoot.toLowerCase())));
    const roots = new Set(goodHeaders.map((h) => h.stateRoot.toLowerCase()));
    const goodClaims = pairs.map((x) => x.claim).filter((c) => c.balanceWei != null);
    const quorum = proofFetch && goodHeaders.length >= 2 && goodClaims.length >= 2;
    if (quorum && quorumAt === null) quorumAt = Date.now();
    if (quorum && (settled.every(Boolean) || Date.now() - quorumAt >= graceMs)) break;
    if (proofFetch && settled.every(Boolean)) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  if (!proofFetch) proofFetch = await proofPromise;
  const pairs = settled.map((pair, i) => pair ?? {
    header: { provider: providers[i].name, error: 'excluded: exceeded quorum window (slow provider)' },
    claim: { provider: providers[i].name, error: 'excluded: exceeded quorum window (slow provider)' },
  });
  return { headers: pairs.map((x) => x.header), claims: pairs.map((x) => x.claim), proofFetch };
}

export async function verifyBalanceLive({ rpcFn, rpcBatchFn = null, providers, proofProvider, address, manipulate = null, simulate = null,
  headerTimeoutMs = HEADER_TIMEOUT_MS, claimTimeoutMs = CLAIM_TIMEOUT_MS,
  proofTimeoutMs = PROOF_TIMEOUT_MS, proofRetries = PROOF_RETRIES }) {
  const t0 = Date.now();
  const fin = await fetchFinalizedQuorum(rpcFn, providers, headerTimeoutMs);
  if (fin?.dissent) return { status: Status.REJECTED, tier: 2, blockHeight: fin.height, reasons: [`finalized header DISAGREEMENT at height ${fin.height}: ${fin.dissent.join(', ')} reported a different hash/stateRoot than quorum ${fin.providers.join('+')} — fork or lying provider, observed dissent is never ignored`], ms: Date.now() - t0 };
  if (!fin) return { status: Status.UNVERIFIED, tier: 0, reasons: ['finalized quorum not reached: >=2 distinct providers must agree on finalized number+hash+stateRoot — UNVERIFIED, no single-provider fallback'], ms: Date.now() - t0 };
  const height = fin.height;
  const tHeight = Date.now();

  const pairPromises = fetchHeadersAndClaims({ rpcFn, rpcBatchFn, providers, height,
    claimMethod: 'eth_getBalance', claimParams: [address, height],
    decodeClaim: (r) => { if (!isQuantity(r)) throw new Error('balance claim is not a valid quantity'); return BigInt(r).toString(); }, manipulate, headerTimeoutMs, claimTimeoutMs });
  const { headers, claims, proofFetch } = await collectWithQuorum(pairPromises, providers,
    fetchProof(rpcFn, proofProvider, address, [], height, proofTimeoutMs, proofRetries),
    { maxWaitMs: Math.max(headerTimeoutMs, claimTimeoutMs), finalizedTuple: fin });
  const tFetched = Date.now();

  let { data: proofData, ...proof } = proofFetch;
  // Declared local attack simulations (Attack Simulation page): tamper with
  // already-fetched data so judge logic must catch it. Never sent upstream.
  if (simulate === 'invalid-proof' && proofData?.accountProof?.length) {
    proofData = JSON.parse(JSON.stringify(proofData));
    const node = proofData.accountProof[proofData.accountProof.length - 1];
    proofData.accountProof[proofData.accountProof.length - 1] =
      node.slice(0, -2) + (node.endsWith('00') ? '01' : '00');
  }
  if (simulate === 'forked-header') {
    const h = headers.find((x) => x.hash && x.stateRoot);
    if (h) { h.hash = '0x' + 'ab'.repeat(32); h.stateRoot = '0x' + 'cd'.repeat(32); h.simulatedFork = true; }
  }
  let proven = null;
  const agreedRoot = fin.stateRoot;
  if (proofData) proven = await verifyAccountProof(agreedRoot, address, proofData);
  // No synthetic claim from proofData.balance: matching claims must come
  // from distinct providers (parity with Public Demo).

  const verdict = judgeIntegrity({ blockHeight: height, headers, claims, proof, proven, finalizedTuple: fin });
  return { ...verdict, address, finalizedTuple: fin, headers, claims, proof,
    providerRoles: { finalizedHeight: fin.provider, headers: headers.filter((h) => h.hash).map((h) => h.provider),
      claims: claims.filter((c) => c.balanceWei != null).map((c) => c.provider), proof: proofProvider.name }, proven: proven?.ok ? proven : (proven ?? null),
    timings: { finalizedMs: tHeight - t0, parallelFetchMs: tFetched - tHeight, totalMs: Date.now() - t0 },
    ms: Date.now() - t0 };
}

/** balanceOf mapping slot: keccak256(abi.encode(holder, slotIndex)). */
export function deriveMappingSlot(holder, slotIndex) {
  if (!isAddress(holder)) throw new Error('deriveMappingSlot: holder must be a 20-byte address');
  const idx = typeof slotIndex === 'bigint' ? slotIndex : (Number.isSafeInteger(slotIndex) ? BigInt(slotIndex) : null);
  if (idx === null || idx < 0n || idx >= 2n ** 256n) throw new Error('deriveMappingSlot: slotIndex must be an integer in [0, 2^256)');
  const enc = new Uint8Array(64);
  enc.set(hexToBytes(holder), 12);
  let v = idx;
  for (let i = 63; i >= 32 && v > 0n; i--) { enc[i] = Number(v & 0xffn); v >>= 8n; }
  return keccak256(enc);
}

/**
 * Tier logic for a BEP-20 balanceOf claim. Same tiers as native balance,
 * plus: token account proof vs agreed stateRoot yields the proven
 * storageRoot; the balanceOf slot proof must verify against THAT root.
 */
export function judgeTokenIntegrity({ blockHeight, headers, claims, proof, provenAccount, provenSlot, finalizedTuple = null, expectedCodeHash = null }) {
  if (!isQuantity(blockHeight)) return { status: Status.UNVERIFIED, tier: 0,
    reasons: ['invalid block height (not a JSON-RPC quantity) — refusing to judge'] };
  if (finalizedTuple != null && !isFinalizedTuple(finalizedTuple)) {
    return { status: Status.UNVERIFIED, tier: 0, blockHeight,
      reasons: ['finalized quorum not established (>=2 distinct providers must agree on number+hash+stateRoot) — refusing to judge'] };
  }
  const reasons = finalizedTuple
    ? [`finalized quorum: ${[...new Set(finalizedTuple.providers)].join('+')} agree on number+hash+stateRoot`] : [];
  const goodHeaders = validHeaders(headers, blockHeight, finalizedTuple);
  const fork = tupleMismatch(headers, blockHeight, finalizedTuple);
  if (fork) return { status: Status.REJECTED, tier: 2, blockHeight,
    reasons: [...reasons, `provider ${fork.provider} header at fixed height DISAGREES with agreed finalized tuple (hash/stateRoot) — fork or lying provider`] };
  if (goodHeaders.length < 2) {
    return { status: Status.UNVERIFIED, tier: 1, blockHeight,
      reasons: [...reasons, `insufficient independent headers (${goodHeaders.length}/2 minimum) — cannot anchor trust`] };
  }
  const roots = new Set(goodHeaders.map((h) => h.stateRoot.toLowerCase()));
  const hashes = new Set(goodHeaders.map((h) => h.hash.toLowerCase()));
  if (roots.size > 1 || hashes.size > 1) {
    return { status: Status.REJECTED, tier: 2, blockHeight,
      reasons: ['independent providers DISAGREE on block hash/stateRoot at fixed height — fork or lying provider'] };
  }
  reasons.push(`T2 header agreement: ${goodHeaders.length} providers, identical hash+stateRoot`);
  const goodClaims = validClaims(claims);
  const distinct = new Set(goodClaims.map((c) => BigInt(c.balanceWei).toString()));
  if (distinct.size > 1) reasons.push(`T1 divergence: providers claim ${distinct.size} different token balances at same height`);
  else if (goodClaims.length >= 2) reasons.push('T1 agreement: identical claimed token balance (necessary, not sufficient)');
  if (!proof || proof.error || !provenAccount) {
    return { status: Status.UNVERIFIED, tier: 2, blockHeight,
      reasons: [...reasons, `proof unavailable (${proof?.error ?? 'not fetched'}) — agreement is not truth`] };
  }
  if (!provenAccount.ok) {
    if (provenAccount.incomplete || proofIncomplete(provenAccount.reason)) return { status: Status.UNVERIFIED, tier: 2, blockHeight,
      reasons: [...reasons, `token account proof incomplete/unavailable: ${provenAccount.reason} — UNVERIFIED`] };
    return { status: Status.REJECTED, tier: 3, blockHeight,
      reasons: [...reasons, `token account proof INVALID against agreed stateRoot: ${provenAccount.reason}`] };
  }
  if (provenAccount.absence) return { status: Status.UNVERIFIED, tier: 2, blockHeight,
    reasons: [...reasons, 'token contract account absent at agreed stateRoot — balanceOf cannot be proven 0 for a nonexistent contract'] };
  if (expectedCodeHash && provenAccount.codeHash?.toLowerCase() !== expectedCodeHash.toLowerCase()) {
    return { status: Status.UNVERIFIED, tier: 2, blockHeight,
      reasons: [...reasons, `token codeHash ${provenAccount.codeHash} != pinned known-token code identity — known-slot assumption unsafe (possible upgrade)`] };
  }
  if (!provenSlot?.ok) {
    if (!provenSlot || provenSlot.incomplete || proofIncomplete(provenSlot.reason)) return { status: Status.UNVERIFIED, tier: 2, blockHeight,
      reasons: [...reasons, `balanceOf slot proof incomplete/unavailable: ${provenSlot?.reason ?? 'missing'} — UNVERIFIED`] };
    return { status: Status.REJECTED, tier: 3, blockHeight,
      reasons: [...reasons, `balanceOf slot proof INVALID against proven storageRoot: ${provenSlot?.reason ?? 'missing'}`] };
  }
  reasons.push(provenSlot.absence ? 'T3 account proof (pinned codeHash) + valid slot absence proof verified locally -> balanceOf 0' : 'T3 account+storage proofs verified locally (stateRoot -> storageRoot -> balanceOf slot; known-slot + pinned codeHash)');
  const liars = goodClaims.filter((c) => BigInt(c.balanceWei).toString() !== provenSlot.provenValueWei);
  if (liars.length) {
    return { status: Status.REJECTED, tier: 3, blockHeight, provenBalanceWei: provenSlot.provenValueWei,
      reasons: [...reasons, ...liars.map((c) => `provider ${c.provider} claimed token balance ${c.balanceWei} != proven ${provenSlot.provenValueWei} — MANIPULATED/FALSE response rejected`)] };
  }
  if (goodClaims.length < 2) {
    return { status: Status.UNVERIFIED, tier: 3, blockHeight, provenBalanceWei: provenSlot.provenValueWei,
      reasons: [...reasons, `only ${goodClaims.length} distinct-provider claim(s) compared to proof (2 minimum) — not VERIFIED`] };
  }
  return { status: Status.VERIFIED, tier: 3, blockHeight, provenBalanceWei: provenSlot.provenValueWei, reasons };
}

/**
 * Live BEP-20 balance verification. Claims are eth_call balanceOf(holder)
 * at the fixed height from every provider (parallel); proof is
 * eth_getProof(token, [mappingSlot], height) from the proof provider.
 * `encodeBalanceOf`/`decodeBalanceOf` are injected so this module stays
 * free of ABI dependencies (app passes viem helpers).
 */
export async function verifyTokenBalanceLive({ rpcFn, rpcBatchFn = null, providers, proofProvider, token, holder, slotIndex,
  encodeBalanceOf, decodeBalanceOf, manipulate = null, expectedCodeHash = null,
  headerTimeoutMs = HEADER_TIMEOUT_MS, claimTimeoutMs = CLAIM_TIMEOUT_MS,
  proofTimeoutMs = PROOF_TIMEOUT_MS, proofRetries = PROOF_RETRIES }) {
  const t0 = Date.now();
  if (!isAddress(token)) throw new Error('verifyTokenBalanceLive: token must be a 20-byte address');
  const slot = deriveMappingSlot(holder, slotIndex); // validates holder+slot pre-network
  encodeBalanceOf(holder); // validate encoder pre-network (result recomputed below)
  const fin = await fetchFinalizedQuorum(rpcFn, providers, headerTimeoutMs);
  if (fin?.dissent) return { status: Status.REJECTED, tier: 2, token, holder, slot, blockHeight: fin.height, reasons: [`finalized header DISAGREEMENT at height ${fin.height}: ${fin.dissent.join(', ')} reported a different hash/stateRoot than quorum ${fin.providers.join('+')} — fork or lying provider, observed dissent is never ignored`], ms: Date.now() - t0 };
  if (!fin) return { status: Status.UNVERIFIED, tier: 0, token, holder, slot, reasons: ['finalized quorum not reached: >=2 distinct providers must agree on finalized number+hash+stateRoot — UNVERIFIED, no single-provider fallback'], ms: Date.now() - t0 };
  const height = fin.height;
  const tHeight = Date.now();
  const callData = encodeBalanceOf(holder);
  const pairPromises = fetchHeadersAndClaims({ rpcFn, rpcBatchFn, providers, height,
    claimMethod: 'eth_call', claimParams: [{ to: token, data: callData }, height],
    decodeClaim: (r) => { if (!isHexData(r) || r.length !== 66) throw new Error('balanceOf claim is not a 32-byte hex word'); return decodeBalanceOf(r).toString(); }, manipulate, headerTimeoutMs, claimTimeoutMs });
  const { headers, claims, proofFetch } = await collectWithQuorum(pairPromises, providers,
    fetchProof(rpcFn, proofProvider, token, [slot], height, proofTimeoutMs, proofRetries),
    { maxWaitMs: Math.max(headerTimeoutMs, claimTimeoutMs), finalizedTuple: fin });
  const tFetched = Date.now();
  const { data: proofData, ...proof } = proofFetch;
  let provenAccount = null, provenSlot = null;
  const agreedRoot = fin.stateRoot;
  if (proofData) {
    provenAccount = await verifyAccountProof(agreedRoot, token, proofData);
    if (provenAccount.ok && !provenAccount.absence) {
      // Bind untrusted proof metadata to proven account fields.
      const metaOk = BigInt(proofData.nonce) === BigInt(provenAccount.nonce)
        && BigInt(proofData.balance) === BigInt(provenAccount.balanceWei)
        && proofData.storageHash.toLowerCase() === provenAccount.storageRoot.toLowerCase()
        && proofData.codeHash.toLowerCase() === provenAccount.codeHash.toLowerCase();
      if (!metaOk) provenAccount = { ok: false, incomplete: true, reason: 'proof metadata inconsistent with proven account fields' };
    }
    if (provenAccount.ok && !provenAccount.absence) {
      const norm = (k) => typeof k === 'string' && /^0x[0-9a-fA-F]{1,64}$/.test(k)
        ? '0x' + k.slice(2).toLowerCase().padStart(64, '0') : null;
      const entry = proofData.storageProof?.find((s) => norm(s.key) === norm(slot));
      provenSlot = await verifyStorageProof(provenAccount.storageRoot, slot, entry);
      if (provenSlot?.ok && entry && BigInt(entry.value) !== BigInt(provenSlot.provenValueWei)) {
        provenSlot = { ok: false, incomplete: true, reason: 'storageProof value metadata inconsistent with proven slot value' };
      }
    }
  }
  const verdict = judgeTokenIntegrity({ blockHeight: height, headers, claims, proof, provenAccount, provenSlot, finalizedTuple: fin, expectedCodeHash });
  return { ...verdict, token, holder, slot, slotIndex, finalizedTuple: fin, headers, claims, proof,
    providerRoles: { finalizedHeight: fin.provider, headers: headers.filter((h) => h.hash).map((h) => h.provider),
      claims: claims.filter((c) => c.balanceWei != null).map((c) => c.provider), proof: proofProvider.name },
    provenAccount: provenAccount?.ok ? provenAccount : (provenAccount ?? null), provenSlot,
    timings: { finalizedMs: tHeight - t0, parallelFetchMs: tFetched - tHeight, totalMs: Date.now() - t0 },
    ms: Date.now() - t0 };
}
