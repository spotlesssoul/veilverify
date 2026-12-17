// Application core shared by server + CLI: flows, integrity, attack
// simulation, evidence, routing report. All external egress via transport
// (mixnet) under armed guard. Direct benchmark data is imported from the
// declared separate-process benchmark (data/bench-direct.json) if present.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { transport } from './transport.mjs';
import { guardState } from './guard.mjs';
import { EvidenceChain } from './evidence.mjs';
import { verifyBalanceLive, verifyTokenBalanceLive } from './verifier.mjs';
import { encodeFunctionData, decodeFunctionResult, parseAbi } from 'viem';
import { flowMainnetRead, flowPancakeQuote, flowTestnetTransfer, testnetWalletStatus } from './flows.mjs';
import { buildReport, reportMarkdown, median, p95, redactIp } from './report.mjs';
import { anchorRoot, anchorState, resetCorruptAnchorState } from './anchor.mjs';
import { DEFAULT_POLICY, checkTransfer } from './policy.mjs';
import { PROVIDERS, PROOF_PROVIDER, WBNB, USDT, BURN, TOKEN_BALANCE_SLOT, TOKEN_CODE_HASH, IP_ECHO, DATA_DIR } from './config.mjs';
import { parseAddress } from './address.mjs';

export const evidence = new EvidenceChain();
const latencySamples = { 'mainnet-read': [], 'pancakeswap-quote': [], 'testnet-read': [], 'integrity-verify': [], 'token-integrity-verify': [] };
// Samples persist across process recycles/runs so median/p95 in the routing
// report are computed from many real samples, not one per run (milestone 2).
const LATENCY_FILE = join(DATA_DIR, 'latency-samples.json');
try {
  if (existsSync(LATENCY_FILE)) {
    const saved = JSON.parse(readFileSync(LATENCY_FILE, 'utf8'));
    for (const k of Object.keys(latencySamples)) if (Array.isArray(saved[k])) latencySamples[k] = saved[k].slice(-200);
  }
} catch { /* corrupt sample file: start fresh, report shows fewer samples */ }
function pushSample(flow, ms) {
  latencySamples[flow].push(ms);
  try { writeFileSync(LATENCY_FILE, JSON.stringify(latencySamples, null, 2)); } catch { /* non-fatal */ }
}
let ips = { direct: null, mixnetExit: null };
const safeJson=(f)=>{try{return JSON.parse(readFileSync(f,'utf8'))}catch{return null}};
const publicIps=()=>({direct:redactIp(ips.direct),mixnetExit:ips.mixnetExit,different:ips.different??null});
let bypassResults = null;

function routingSnapshot() {
  const g = guardState();
  return { transport: transport.state, coverTraffic: transport.coverTraffic,
    guardArmed: g.armed, guardBlockedCount: g.blockedCount };
}
function logEvidence(flow, method, result, integrity = null, policy = null) {
  return evidence.append({
    flow, method,
    blockContext: result?.blockHeight ?? null,
    integrity: integrity ?? (result?.status ? { status: result.status } : null),
    policy, routing: routingSnapshot(),
    detail: { ms: result?.ms ?? null },
  });
}

export async function runFlows() {
  const out = {};
  out.mainnetRead = await flowMainnetRead();
  pushSample('mainnet-read', out.mainnetRead.ms);
  logEvidence('mainnet-balance-token-read', 'eth_getBalance+eth_call', out.mainnetRead);
  out.quote = await flowPancakeQuote();
  pushSample('pancakeswap-quote', out.quote.ms);
  logEvidence('pancakeswap-quote', 'eth_call', out.quote);
  const tw0 = Date.now(); out.testnetWallet = await testnetWalletStatus(); pushSample('testnet-read', Date.now() - tw0);
  return out;
}

export async function runTransfer() {
  const policy = checkTransfer(DEFAULT_POLICY, { chainId: 97, valueWei: (10n ** 14n).toString(),
    to: '0x000000000000000000000000000000000000dEaD' });
  if (!policy.allow) return { status: 'POLICY_REJECTED', policy };
  const r = await flowTestnetTransfer();
  logEvidence('testnet-transfer', 'eth_sendRawTransaction', r, { status: r.status }, policy);
  return { ...r, policy };
}

const rpcFn = (url, method, params, opts) => transport.rpc(url, method, params, opts);
const rpcBatchFn = (url, calls, opts) => transport.rpcBatch(url, calls, opts);

export async function runIntegrity(addressInput) {
  const address = parseAddress(addressInput, WBNB, 'wallet address'); // validated pre-network
  const v = await verifyBalanceLive({ rpcFn, rpcBatchFn, providers: PROVIDERS, proofProvider: PROOF_PROVIDER, address });
  pushSample('integrity-verify', v.ms);
  const rec = logEvidence('response-integrity-verify', 'eth_getProof', v,
    { status: v.status, tier: v.tier, reasons: v.reasons });
  return { ...v, evidenceSeq: rec.seq, evidenceHash: rec.hash };
}

/** Attack Simulation: one provider's claim is manipulated locally (declared).
 *  The verifier must REJECT it against the proven balance. */
export async function runAttackSimulation(addressInput) {
  const address = parseAddress(addressInput, WBNB, 'wallet address');
  const v = await verifyBalanceLive({ rpcFn, rpcBatchFn, providers: PROVIDERS, proofProvider: PROOF_PROVIDER, address,
    manipulate: { provider: 'publicnode', apply: (wei) => (BigInt(wei) + 100n * 10n ** 18n).toString() } });
  const rec = logEvidence('attack-simulation', 'eth_getProof', v,
    { status: v.status, tier: v.tier, reasons: v.reasons, simulatedManipulation: 'publicnode claim +100 BNB (local, declared)' });
  return { ...v, simulatedManipulation: 'publicnode claim +100 BNB (local, declared)',
    evidenceSeq: rec.seq, evidenceHash: rec.hash };
}


export async function runAttackVariant(variant, addressInput) {
  const address = parseAddress(addressInput, WBNB, 'wallet address');
  if (variant === 'fake-balance') return runAttackSimulation(address);
  if (!['invalid-proof', 'forked-header'].includes(variant))
    return { status: 'UNVERIFIED', reasons: [`unknown attack variant ${variant}`] };
  const v = await verifyBalanceLive({ rpcFn, rpcBatchFn, providers: PROVIDERS, proofProvider: PROOF_PROVIDER,
    address, simulate: variant });
  const rec = logEvidence('attack-simulation', 'eth_getProof', v,
    { status: v.status, tier: v.tier, reasons: v.reasons, simulatedManipulation: `${variant} (local, declared)` });
  return { ...v, simulatedManipulation: `${variant} (local, declared)`, evidenceSeq: rec.seq, evidenceHash: rec.hash };
}

const ERC20_ABI = parseAbi(['function balanceOf(address) view returns (uint256)']);
/** BEP-20 balanceOf integrity: storage-slot proof vs agreed stateRoot. */
export async function runTokenIntegrity(tokenInput, holderInput, manipulate = null) {
  const token = parseAddress(tokenInput, USDT, 'token contract address');
  const holder = parseAddress(holderInput, BURN, 'wallet address');
  const slotIndex = TOKEN_BALANCE_SLOT[token.toLowerCase()];
  if (slotIndex == null) {
    const v = { status: 'UNVERIFIED', tier: 0, token, holder, ms: 0,
      reasons: [`balanceOf slot index unknown for ${token} (known: USDT, WBNB); no network request sent`] };
    const rec = logEvidence('token-integrity-verify', 'eth_getProof+eth_call', v,
      { status: v.status, tier: v.tier, reasons: v.reasons, token, slotIndex: null });
    return { ...v, evidenceSeq: rec.seq, evidenceHash: rec.hash };
  }
  const v = await verifyTokenBalanceLive({ rpcFn, rpcBatchFn, providers: PROVIDERS, proofProvider: PROOF_PROVIDER,
    token, holder, slotIndex, manipulate, expectedCodeHash: TOKEN_CODE_HASH[token.toLowerCase()],
    encodeBalanceOf: (h) => encodeFunctionData({ abi: ERC20_ABI, functionName: 'balanceOf', args: [h] }),
    decodeBalanceOf: (data) => decodeFunctionResult({ abi: ERC20_ABI, functionName: 'balanceOf', data }) });
  pushSample('token-integrity-verify', v.ms);
  const rec = logEvidence('token-integrity-verify', 'eth_getProof+eth_call', v,
    { status: v.status, tier: v.tier, reasons: v.reasons, token, slotIndex });
  return { ...v, evidenceSeq: rec.seq, evidenceHash: rec.hash };
}

/**
 * Repeated latency sampling of the three flows through the warm tunnel.
 * Each sample is a real mixnet run; results feed routing-report median/p95.
 */
export async function runLatencySampling(rounds = 5) {
  const out = { rounds, samples: {} };
  for (let i = 0; i < rounds; i++) {
    const r = await runFlows();
    out.samples[`round-${i}`] = { mainnetReadMs: r.mainnetRead.ms, quoteMs: r.quote.ms };
  }
  return out;
}

export async function measureIps() {
  const { res } = await transport.fetch(IP_ECHO);
  const txt = await res.text(); if (txt.length > 10000) throw new Error('ip echo response too large'); const j = JSON.parse(txt);
  const { isIP } = await import('node:net');
  if (!isIP(String(j.ip ?? ''))) throw new Error('ip echo returned non-IP value');
  ips.mixnetExit = j.ip;
  const benchFile = join(DATA_DIR, 'bench-direct.json');
  if (existsSync(benchFile)) { const bench = safeJson(benchFile) ?? {}; ips.direct = bench.directIp ?? ips.direct; }
  // different computed pre-redaction when raw direct known; from a redacted
  // copy only a differing visible prefix proves difference, else null.
  ips.different = null;
  if (ips.direct && isIP(String(ips.direct))) ips.different = ips.direct !== ips.mixnetExit;
  else if (ips.direct) { const pre = String(ips.direct).split('.xxx')[0]; if (pre && !ips.mixnetExit.startsWith(pre + '.')) ips.different = true; }
  writeFileSync(join(DATA_DIR, 'ips.json'), JSON.stringify({ direct: redactIp(ips.direct), mixnetExit: ips.mixnetExit, different: ips.different }, null, 2));
  return publicIps();
}

export function setBypassResults(r) { bypassResults = r; }
function loadBypass() {
  if (bypassResults) return bypassResults;
  const f = join(DATA_DIR, 'bypass.json');
  return existsSync(f) ? safeJson(f) : null;
}

export function currentReport({ persist = false } = {}) {
  const benchFile = join(DATA_DIR, 'bench-direct.json');
  const bench = existsSync(benchFile) ? safeJson(benchFile) : null;
  if (bench?.directIp && !ips.direct) ips.direct = bench.directIp;
  const ipsFile = join(DATA_DIR, 'ips.json');
  if (!ips.mixnetExit && existsSync(ipsFile)) try { ips = { ...JSON.parse(readFileSync(ipsFile, 'utf8')), direct: ips.direct }; } catch {}
  const latency = {};
  for (const [flow, samples] of Object.entries(latencySamples)) {
    const direct = bench?.latency?.[flow] ?? [];
    if (!samples.length && !direct.length) continue;
    latency[flow] = {
      directSamples: direct, mixnetSamples: samples,
      directMedian: median(direct), directP95: p95(direct),
      mixnetMedian: median(samples), mixnetP95: p95(samples),
    };
  }
  const report = buildReport({
    generatedAt: new Date().toISOString(),
    coverTraffic: transport.coverTraffic,
    tunnelSetupMs: transport.setupMs,
    ips: publicIps(), bypass: loadBypass(), latency,
    guardAllowHosts: guardState().allowHosts,
  });
  if (persist) {
    writeFileSync(join(DATA_DIR, 'routing-report.json'), JSON.stringify(report, null, 2));
    writeFileSync(join(DATA_DIR, 'routing-report.md'), reportMarkdown(report));
  }
  return report;
}

export function resetAnchorState() { const r = resetCorruptAnchorState(); if (r.status === 'RESET') evidence.append({ flow: 'anchor-state-reset', detail: { quarantined: r.quarantined } }); return r; }
export async function anchorEvidence() {
  const r = await anchorRoot(evidence.head, evidence.count);
  if (r.status === 'ANCHORED') {
    evidence.append({ flow: 'evidence-anchor', method: 'anchor(bytes32,uint64)',
      integrity: { status: 'ANCHORED', root: r.root, txHash: r.txHash }, routing: routingSnapshot() });
  }
  return { ...r, evidenceRoot: evidence.head, evidenceCount: evidence.count };
}

export function status() {
  return {
    transport: transport.status(),
    evidence: { count: evidence.count, root: evidence.head, recoveredFromCorrupt: evidence.recoveredFromCorrupt ? String(evidence.recoveredFromCorrupt).split(/[\\/]/).pop() : null },
    anchor: anchorState(),
    policy: { allowedChainIds: DEFAULT_POLICY.allowedChainIds, maxTransferWei: DEFAULT_POLICY.maxTransferWei, methods: DEFAULT_POLICY.allowedMethods.length, hosts: DEFAULT_POLICY.allowedHosts.length },
    ips: publicIps(),
  };
}
