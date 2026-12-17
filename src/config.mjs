// Central configuration. All endpoints are free public RPCs (no keys, no
// accounts). Provider roles reflect Spike 1 measurements (2026-12-17):
// - dataseed (official): fast headers, refuses eth_getProof.
// - publicnode: fast headers + latest-only proof (unusable via mixnet).
// - blastapi: only free historical (fixed-height) proof path found; slow.
// - 48club: headers OK, proof pruned (accountProof null).
export const PROVIDERS = [
  { name: 'dataseed', url: 'https://bsc-dataseed.bnbchain.org', role: 'header' },
  { name: 'publicnode', url: 'https://bsc-rpc.publicnode.com', role: 'header+balance' },
  { name: 'blastapi', url: 'https://bsc-mainnet.public.blastapi.io', role: 'header+proof' },
  { name: '48club', url: 'https://rpc-bsc.48.club', role: 'header' },
];
export const PROOF_PROVIDER = PROVIDERS.find((p) => p.role.includes('proof'));
export const TESTNET_RPC = 'https://bsc-testnet-rpc.publicnode.com';
export const TESTNET_RPC2 = 'https://bsc-testnet-dataseed.bnbchain.org'; // official dataseed; receipt cross-check
export const TESTNET_CHAIN_ID = 97;
export const MAINNET_CHAIN_ID = 56;

// Well-known mainnet contracts (public data; used for read-only demo flows).
export const WBNB = '0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c';
export const USDT = '0x55d398326f99059fF775485246999027B3197955';
// PancakeSwap V2 router — address from official PancakeSwap developer docs
// (contracts/v2/addresses), confirmed in Spike 2.
export const PANCAKE_V2_ROUTER = '0x10ED43C718714eb63d5aA57B78B54704E256024E';
export const BURN = '0x000000000000000000000000000000000000dEaD';

export const IP_ECHO = 'https://api.ipify.org?format=json';

// Cover traffic: ON by default for the privacy claim (timing protection).
// Spike 2 measured cover-on setup 83s, requests 0.69–6.9s afterwards.
// Set COVER_TRAFFIC=off only for comparison runs; the mode is always
// recorded in the routing report and evidence.
export const COVER_TRAFFIC = (process.env.COVER_TRAFFIC ?? 'on') !== 'off';

// Tunnel setup reliability (2026-12-17: repeated 180s setup timeouts on
// Windows + VM). Gateway registration succeeded; failure was IPR handshake:
// first candidate timed out ~12s, rotation then stalled for the remaining
// overall budget. Bound each IPR attempt so rotation actually rotates, and
// give the overall budget room for several attempts. Fail-closed unchanged:
// no clearnet fallback, cover traffic stays ON by default.
const boundedEnv = (k, d, lo, hi) => {
  const v = Number(process.env[k] ?? d);
  return Number.isFinite(v) ? Math.min(hi, Math.max(lo, Math.round(v))) : d;
};
// Overall budget is a gateway-rotation lottery bound, not a patience
// bound: measured successful setups are 20-105s, while a bad gateway
// stalls silently after registration (observed >240s on Windows, 62s
// silent phase on VM) before IPR discovery even starts. Recycling at
// 150s draws a fresh gateway/identity sooner than waiting out 240s.
export const TUNNEL_SETUP_TIMEOUT_MS = boundedEnv('TUNNEL_SETUP_TIMEOUT_MS', 150000, 30000, 900000);
export const NYM_IPR_ATTEMPT_TIMEOUT_MS = boundedEnv('NYM_IPR_ATTEMPT_TIMEOUT_MS', 15000, 3000, 120000);
export const NYM_IPR_MAX_ATTEMPTS = boundedEnv('NYM_IPR_MAX_ATTEMPTS', 8, 1, 50);
export const NYM_CONNECT_TIMEOUT_MS = boundedEnv('NYM_CONNECT_TIMEOUT_MS', 20000, 3000, 180000);
// Optional operator pinning (empty = auto-discovery, the default). Pinning
// can help when auto-discovery keeps landing on dead IPRs/gateways, but a
// pinned node is a trust/availability choice, so it is never set silently.
export const NYM_PREFERRED_IPR = (process.env.NYM_PREFERRED_IPR ?? '').trim() || undefined;
export const NYM_PREFERRED_GATEWAY = (process.env.NYM_PREFERRED_GATEWAY ?? '').trim() || undefined;

import { fileURLToPath } from 'node:url';
export const DATA_DIR = fileURLToPath(new URL('../data/', import.meta.url));
const numEnv=(k,d)=>{const v=Number(process.env[k]??d);return Number.isFinite(v)&&v>0?v:d};
export const RPC_TIMEOUT_MS = numEnv('RPC_TIMEOUT_MS',90000);

// Per-provider timeouts for the integrity verifier (milestone 2 hardening).
// Measured direct: fast headers <0.4s, 48.club header 6-7.4s, BlastAPI
// proof 6.8-8.4s; mixnet adds ~0.7-5s RTT. Timeouts bound the slowest
// provider instead of serializing behind it; a timed-out provider is
// recorded as an error and tier logic decides (never silently trusted).
export const HEADER_TIMEOUT_MS = numEnv('HEADER_TIMEOUT_MS',60000);
export const CLAIM_TIMEOUT_MS = numEnv('CLAIM_TIMEOUT_MS',60000);
export const PROOF_TIMEOUT_MS = numEnv('PROOF_TIMEOUT_MS',90000);
export const PROOF_RETRIES = Number(process.env.PROOF_RETRIES ?? 1);

// BEP-20 balanceOf mapping slot indices, verified live 2026-12-17 by
// scripts/find-token-slot.mjs: eth_getProof storage value at
// keccak256(abi.encode(holder, index)) equalled balanceOf(holder) exactly
// for both tokens (USDT index 1, WBNB index 3). Slot layout can change if
// a token contract is upgraded; the verifier detects mismatch as REJECTED
// claim-vs-proven only when claims agree with each other — re-run the
// finder script if a token upgrades.
export const TOKEN_BALANCE_SLOT = { [USDT.toLowerCase()]: 1, [WBNB.toLowerCase()]: 3 };
// Pinned code identity for the known-slot assumption (fixture-captured
// 2026-12-17). Mismatch (upgrade/layout change) => UNVERIFIED, never a
// lying-provider accusation against honest eth_call claims.
export const TOKEN_CODE_HASH = {
  [USDT.toLowerCase()]: '0x97a48aa4c129657440dafdacd4c836389734d28cc4a0ca7403e68da660a74a59',
  [WBNB.toLowerCase()]: '0xb7d84205eaaf83ce7b3940c6beaad6d22790255e34a9a2b486aa8cdfff118fe6',
};
export const EMPTY_CODE_HASH = '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470';

// smolmix defaults clientId to the shared constant 'smolmix-wasm' and
// Node storage is in-memory, so every recycle presents fresh keys under
// the same client id. A unique per-process id avoids stale gateway
// registration collisions across recycles/users. NYM_DEBUG=1 enables
// smolmix debug logging for phase diagnosis.
export const NYM_CLIENT_ID = (process.env.NYM_CLIENT_ID ?? '').trim()
  || `veilverify-${Math.random().toString(36).slice(2, 10)}`;
export const NYM_DEBUG = process.env.NYM_DEBUG === '1';
