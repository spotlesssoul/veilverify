# VeilVerify — Privacy-Preserving RPC Integrity for BNB Chain via Nym

> **Nym protects the route. This product verifies the integrity of what comes back.**
> Protect the route. Verify the response.

By spotlesssoul. Sibling of VeilPay.

Most privacy-RPC tools stop at hiding your IP from the RPC provider. But the
provider (or a gateway in front of it) can still **lie**: return a fabricated
balance that passes format validation. VeilVerify independently verifies **supported balance responses**
(native BNB + BEP-20 `balanceOf`) against an agreed BNB Chain stateRoot
and explicitly rejects or marks unverifiable claims — it does not
guarantee every RPC response. This closes that gap for BNB Chain
agents and wallets:

1. **Route privacy (P0, Local Console)** — in the local console, wallet-linked RPC traffic goes through the Nym mixnet
   (`@nymproject/mix-fetch`), fail-closed: if the tunnel dies, requests fail.
   There is no silent clearnet fallback. An in-process egress guard blocks
   any direct connection attempt before it leaves the process.
2. **Response integrity (P1)** — balances are verified in tiers:
   multi-provider comparison at a fixed finalized block → finalized quorum
   (≥2 distinct providers agree on number+hash+stateRoot; disagreement REJECTED) → `eth_getProof` (EIP-1186)
   Merkle proof verified locally against the agreed stateRoot. This covers
   native BNB balances and BEP-20 `balanceOf` via storage-slot proofs
   (stateRoot → token storageRoot → mapping slot; slot indices verified live,
   see `scripts/find-token-slot.mjs`). A manipulated claim is **REJECTED**;
   missing proof or insufficient independence is **UNVERIFIED** — never
   silently "verified". Provider fetches run concurrently (JSON-RPC batches)
   with per-provider timeouts and a quorum cut-off for slow providers;
   excluded providers are recorded, never silently trusted.
3. **Evidence (P1)** — every flow, verdict, and policy decision is appended
   to a hash-chained evidence log; the root can be anchored on BSC testnet
   (`EvidenceAnchor` contract, root + count only). Third parties can verify
   the chain with `npm run verify-evidence`.

## Quick start

```bash
npm ci   # Node >=22 required
npm test            # 164 tests: guard bypass + signature regression, local-server
                    # CSRF/token regression, verifier tamper cases,
                    # parallel/quorum fetch, token storage proof, evidence
                    # chain, policy, anchor contract (local EVM)
npm run bench       # declared clearnet latency/IP baseline (separate process)
npm run demo        # full run via mixnet: flows, latency sampling x5,
                    # integrity x3, token integrity, attack simulation,
                    # testnet transfer, anchor, routing report
npm run drill       # tunnel-death recovery drill: fail-closed during
                    # outage + supervisor recycle (writes data/recovery-drill.json)
npm start           # local demo UI at http://127.0.0.1:8787 (loopback only)
```

Tunnel startup races 3 candidate processes in parallel
(`TUNNEL_RACE_CANDIDATES`, default 3): each draws its own gateway/IPR/
identity, the first ready tunnel becomes the console, losers are
killed, and a candidate stalled before IPR discovery is redrawn at
40s (`TUNNEL_PHASE_DEADLINE_MS`; per-candidate budget 75s). The
console URL answers immediately with an honest progress page; actions
unlock only on the winning tunnel — no clearnet fallback, cover
traffic ON. Measured single-attempt setups were 16-52s when gateway
registration completed; gateway/IPR availability is an external
network dependency and registration can stall network-wide, in which
case the race keeps redrawing and the progress page says so instead
of pretending. Unique per-candidate client ids are used (smolmix's
shared default never is). `NYM_DEBUG=1` enables phase logging.
Optional operator pinning: `NYM_PREFERRED_IPR` / `NYM_PREFERRED_GATEWAY`
(empty = auto-discovery; pinning is a trust/availability choice, never
set silently). `COVER_TRAFFIC=off` is a diagnostic comparison mode
only and is recorded in evidence/report; it weakens timing protection.

Testnet transfer/anchoring need a funded BSC testnet key in `data/.env.local`
(`PK=0x…`, mode 600). Without it those steps report `BLOCKED_*` honestly.
Mainnet is read-only; no mainnet keys or funds are ever used.

<!-- snapshot-latency:start -->
Measured snapshot 2026-12-16T18:59:38.611Z (single dataset: `data/snapshot.json`, synced 2026-12-17T04:49:13.383Z). Latency ms, median / observed p95 (small samples — tail observations, not stable benchmarks):

| Flow | Direct | Mixnet | Samples (d/m) |
|---|---|---|---|
| mainnet-read | 116 / 470 | 2270 / 23073 | 10/8 |
| pancakeswap-quote | 58 / 95 | 971 / 2767 | 10/8 |
| testnet-read | 111 / 440 | 1143 / 21251 | 10/8 |
| integrity-verify | — / — | 10626 / 22616 | 0/4 |
| token-integrity-verify | — / — | 6813 / 6813 | 0/1 |
<!-- snapshot-latency:end -->

## Attack Simulation (judge-falsifiable)

One button: a provider's balance claim is manipulated locally (+100 BNB,
declared). The verifier must reject it against the proven balance and show
why. Falsify us: feed your own manipulated provider, flip a proof byte, or
present a fork header — if the verifier still accepts, our claim fails.
Tamper cases are also in `test/verifier.test.mjs` with a real proof fixture.

## Architecture

Node core + local web UI in one process (browser talks only to loopback):

- `src/transport.mjs` — tunnel manager: warm start, progress states,
  fail-closed requests, cover-traffic mode recorded.
- `src/guard.mjs` — egress guard: allowlist frozen from tunnel-setup hosts,
  blocks fetch/http/net/socket/tls/dns/UDP/WebSocket direct attempts.
  All connect signatures normalized (port-first included), default-deny.
- `src/server-security.mjs` — local UI hardening: loopback Host check,
  cross-origin rejection, per-process session token on state-changing
  POSTs, explicit confirmation for transfer/anchor/recycle.
- `src/verifier.mjs` — tiered integrity verifier (pure judge logic +
  live parallel multi-provider fetch with timeouts/quorum; native +
  BEP-20 storage-slot proofs).
- `src/flows.mjs` — mainnet balance/token read, PancakeSwap quote,
  testnet transfer (local signing + receipt).
- `src/evidence.mjs` / `src/anchor.mjs` / `contracts/EvidenceAnchor.sol`
- `src/report.mjs` — 4-part routing report (flows, source-IP, bypass,
  latency) generated from real run data to `data/routing-report.md`.
- `src/policy.mjs` — agent policy at the enforcement point (read-only
  method/host allowlist — generic RPC cannot send raw transactions;
  chain/value/destination/calldata limits at the signing boundary),
  decisions logged to evidence.
- `src/supervisor.mjs` — parallel tunnel race + loopback proxy; fresh race on winner death.

## Honest limits

- Testnet transfer/anchor receipt status (CONFIRMED/ANCHORED) requires
  two distinct testnet endpoints to agree on the receipt identity fields
  (hash computed locally; hash/from/to/contractAddress verified; value 0 /
  gas-capped). Single-provider or malformed receipt is
  BROADCAST_UNVERIFIED_RECEIPT, never a silent confirmation. Residual:
  both endpoints could share an upstream.

- The RPC provider still sees the queried address, balances, transaction
  contents, and arrival timing. Nym reduces direct linkability between the
  user network IP and RPC activity, but does not eliminate all
  traffic-correlation risks. This is network-metadata privacy, not on-chain
  anonymity. The public website's Public Demo is NOT mixnet: it queries
  providers directly from the visitor browser (provider sees visitor IP +
  queried address); private routing runs only in the Local Console, which
  also accepts a judge-chosen wallet address.
- The guard is **in-process**: child processes, native addons, worker
  threads with fresh globals, and the host OS are outside its reach
  (measured and declared in the routing report; the product never spawns
  network children on the product path — the clearnet benchmark is a
  separate, declared, public-data-only process).
- A state proof proves "correct against **this** stateRoot". Trust in the
  root comes from independent header agreement + BSC finality. A single
  consistent liar (header + proof) is mitigated, not eliminated; shared
  upstream / collusion risk remains and is declared.
- Fixed-height proof currently depends on one free provider (BlastAPI
  mainnet; official endpoints refuse `eth_getProof`, others prune or serve
  `latest` only, and `latest` proofs cannot be bracketed over mixnet
  latency). When proof is unavailable the verdict is UNVERIFIED.
- Evidence anchoring proves the log was not modified **after** anchoring.
  It does not prove mixnet traversal or gateway honesty.
- Cover traffic is ON by default; setup/latency figures include it.

## Verified on BSC testnet (chain 97)

- Testnet transfer via mixnet, locally signed, receipt `0x1`
  (tx `0xca15fae8…e500`, block 148855869).
- `EvidenceAnchor` deployed at `0xd38eed8dc13ef330405cc69b676ba86f535aebcd`;
  latest snapshot anchor count 34 (tx `0xee2404f6…2788`, block 148858323);
  verify via `getAnchor(root)` anchorer+count (bare `isAnchored` proves
  presence only, not who anchored — contract is permissionless).
- Milestone 2 (2026-12-17): parallel/quorum verifier (mixnet integrity
  median 6.8s over 3 runs vs 24.3s serial), USDT `balanceOf` storage-slot
  proof VERIFIED via mixnet, tunnel-death recovery drill PASS
  (fail-closed during outage, recycle recovery 24.1s), 36/36 tests at
  that milestone (suite since grown to 164/164 after repeated audit rounds).
  See `BUILD-LOG.md`.

See `BUILD-LOG.md` for milestone evidence and remaining work.
