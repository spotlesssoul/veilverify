// Flow registry + 4-part routing report generator.
// Parts: (1) outbound flows mixnet vs clearnet + why, (2) source-IP
// before/after, (3) bypass prevention/detection results, (4) latency
// direct vs mixnet for >=3 flows (median/p95). Generated from real run
// data only; missing data is reported as missing, never invented.

export const FLOW_REGISTRY = [
  { id: 'rpc-mainnet-reads', route: 'mixnet', why: 'wallet-linked reads must not expose user IP to RPC provider' },
  { id: 'rpc-integrity-headers-claims-proof', route: 'mixnet', why: 'verification traffic gets same metadata protection' },
  { id: 'rpc-token-integrity-storage-proof', route: 'mixnet', why: 'BEP-20 balanceOf slot proof + claims, same metadata protection' },
  { id: 'pancakeswap-quote', route: 'mixnet', why: 'trading intent metadata' },
  { id: 'rpc-testnet-transfer', route: 'mixnet', why: 'broadcast must not link IP to signing wallet' },
  { id: 'ip-echo-check', route: 'mixnet', why: 'measures exit IP as seen by a third party' },
  { id: 'nym-tunnel-transport', route: 'mixnet-transport', why: 'gateway/validator connections of the mixnet client itself (guard allowlist)' },
  { id: 'clearnet-latency-benchmark', route: 'clearnet-declared', why: 'direct baseline for latency comparison; separate short-lived process, public data only, no wallet address, declared here' },
  { id: 'local-ui', route: 'loopback', why: 'browser talks only to 127.0.0.1; all external egress is server-side through guard+mixnet' },
];

export function median(xs) {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? s[mid] : Math.round((s[mid - 1] + s[mid]) / 2);
}
export function p95(xs) {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor(0.95 * s.length))];
}

import { isIP } from 'node:net';
export function redactIp(ip) {
  if (ip == null || ip === '') return null;
  // Idempotent: an already-redacted value (loaded from a public copy)
  // stays redacted, never degrades to 'unavailable' on re-redaction.
  if (typeof ip === 'string'
      && /^(\d{1,3}\.\d{1,3}\.xxx\.xxx|[0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4}:xxxx:xxxx:xxxx:xxxx) \(redacted\)$/.test(ip)) return ip;
  if (!isIP(String(ip))) return 'unavailable (invalid echo response)';
  const v4 = ip.match(/^(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}$/);
  if (v4) return `${v4[1]}.xxx.xxx (redacted)`;
  if (ip.includes(':')) { // IPv6 incl. ::ffff:a.b.c.d mapped form
    const mapped = ip.match(/^(.*:)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/);
    if (mapped) return `${mapped[1]}xxxx:xxxx (redacted)`;
    const [head, tail] = ip.split('::');
    const hp = head ? head.split(':').filter(Boolean) : [];
    const tp = tail ? tail.split(':').filter(Boolean) : [];
    const parts = [...hp, ...Array(Math.max(0, 8 - hp.length - tp.length)).fill('0'), ...tp];
    return `${parts[0] ?? '0'}:${parts[1] ?? '0'}:xxxx:xxxx:xxxx:xxxx (redacted)`;
  }
  return ip;
}

export function buildReport({ generatedAt, coverTraffic, tunnelSetupMs, ips, bypass, latency, guardAllowHosts }) {
  const report = {
    generatedAt, coverTraffic, tunnelSetupMs,
    part1_flows: FLOW_REGISTRY,
    part2_sourceIp: ips ? { direct: redactIp(ips.direct), mixnetExit: isIP(String(ips.mixnetExit ?? '')) ? (ips.different === true ? ips.mixnetExit : redactIp(ips.mixnetExit)) : null,
      different: typeof ips.different === 'boolean' ? ips.different : null,
      note: 'Direct IP redacted in public copies. Different is computed before redaction (null = not measured / cannot prove from redacted copy). Redaction does not alter the evidence hash-chain or anchored roots.' }
      : { direct: null, mixnetExit: null, different: null, note: 'not measured this run' },
    part3_bypass: bypass ?? { note: 'run npm test (guard suite) / demo to populate' },
    part4_latency: latency ?? {},
    guardAllowHosts: guardAllowHosts ?? [],
    boundaries: [
      'Guard is in-process: child processes, native addons, worker threads with fresh globals, and host OS are outside its reach (declared escape surface).',
      'RPC provider still sees queried address, balances, tx contents, and arrival timing. Nym reduces direct linkability between the user network IP and RPC activity, but does not eliminate all traffic-correlation risks. RPC providers can still observe wallet addresses and request contents they receive.',
      'Evidence anchoring proves post-anchor tamper-evidence only; not Nym traversal, not gateway honesty.',
    ],
  };
  return report;
}

export function reportMarkdown(r) {
  const L = [];
  L.push('# Routing Report — Privacy-Preserving RPC Integrity (BNB Chain via Nym)');
  L.push('');
  L.push(`Generated: ${r.generatedAt} · Cover traffic: ${r.coverTraffic ? 'ON' : 'OFF'} · Tunnel setup: ${r.tunnelSetupMs ?? 'n/a'} ms`);
  L.push('');
  L.push('## 1. Outbound flows (mixnet vs clearnet, and why)');
  L.push('');
  L.push('| Flow | Route | Why |');
  L.push('|---|---|---|');
  for (const f of r.part1_flows) L.push(`| ${f.id} | ${f.route} | ${f.why} |`);
  L.push('');
  L.push('## 2. Source-IP check');
  L.push('');
  L.push(`- Direct (clearnet benchmark process, redacted in public copies): ${redactIp(r.part2_sourceIp.direct) ?? 'not measured'}`);
  L.push(`- Mixnet exit (as seen by echo service): ${r.part2_sourceIp.mixnetExit ?? 'not measured'}`);
  if (r.part2_sourceIp.direct && r.part2_sourceIp.mixnetExit) {
    L.push(`- Different: **${typeof r.part2_sourceIp.different === 'boolean' ? r.part2_sourceIp.different : 'not measured'}**`);
    L.push('- Redaction note: direct IP last two octets are masked in public copies; this does not alter the evidence hash-chain or anchored roots.');
  }
  L.push('');
  L.push('## 3. Bypass prevention / detection');
  L.push('');
  if (Array.isArray(r.part3_bypass?.results)) {
    L.push('| Attempt | Result | Server hits |');
    L.push('|---|---|---|');
    for (const b of r.part3_bypass.results) L.push(`| ${b.attempt} | ${b.result} | ${b.serverHits ?? '—'} |`);
  } else L.push(r.part3_bypass?.note ?? 'not run');
  L.push('');
  L.push('## 4. Latency direct vs mixnet (ms, median / observed p95 — small samples, see counts)');
  L.push('');
  L.push('| Flow | Direct | Mixnet | Samples (d/m) |');
  L.push('|---|---|---|---|');
  for (const [flow, v] of Object.entries(r.part4_latency)) {
    L.push(`| ${flow} | ${v.directMedian ?? '—'} / ${v.directP95 ?? '—'} | ${v.mixnetMedian ?? '—'} / ${v.mixnetP95 ?? '—'} | ${v.directSamples?.length ?? 0}/${v.mixnetSamples?.length ?? 0} |`);
  }
  L.push('');
  L.push('## Declared boundaries');
  L.push('');
  for (const b of r.boundaries) L.push(`- ${b}`);
  L.push('');
  L.push(`Guard allowlist (tunnel hosts, frozen at arm): ${r.guardAllowHosts.join(', ') || 'n/a'}`);
  return L.join('\n') + '\n';
}
