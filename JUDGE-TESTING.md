# VeilVerify — Judge Testing Package

Audited baseline: `82c5600` (friend-audit fix round on top; verify `git rev-parse HEAD` against repo main) · Website: https://veilverify.vercel.app/ · Repo: https://github.com/spotlesssoul/veilverify

VeilVerify is a privacy-preserving RPC security layer for BNB Chain. The public website is the demonstration layer (measured-evidence snapshot + Public Demo live direct-RPC verification + browser proof simulation). The local Node console is the operational path (live Nym mixnet transport, egress guard, live RPC verification). Public Demo accepts a wallet address (direct browser RPC, NOT mixnet); Local Console accepts the same input live via mixnet. No account or login.

## A. Public demo (no setup, ~3 minutes)
1. Open https://veilverify.vercel.app/ — Dashboard snapshot evidence, labeled measured, not live.
2. Private Routing — IP comparison, 6/6 wallet-linked flows via mixnet, 14 bypass attempts BLOCKED 0 hits, declared child-process boundary.
3. Response Integrity — VERIFIED tier 3, 3/3 providers, state proof.
4. Attack Simulation — run Fake Balance (+100 BNB) and Invalid Proof; both must return REJECTED. This runs real verifier logic in your browser against an embedded real proof fixture; it is not live mixnet traffic.
5. Evidence Center — open the BscScan anchor link; status Success, block 148858323, contract 0xd38eed8dc13ef330405cc69b676ba86f535aebcd. Anchoring proves post-anchor tamper-evidence, not prior truth.

## B. Repository tests (independent, ~5 minutes)
```bash
git clone https://github.com/spotlesssoul/veilverify && cd veilverify
npm ci
npm test            # 164/164 expected
npm run test:browser # 15/15 XSS/CSP expected (Local Console + public website)
npm run verify-evidence
```
Inspect `src/guard.mjs` (egress guard), `src/verifier.mjs` (finalized quorum, proof validation), `src/server-security.mjs` (local API), and `test/` regression suites including guard signatures, finalized quorum FQ-A–E, and browser XSS.

## C. Local operational run (live Nym + RPC)
```bash
npm start   # supervisor + warm Nym tunnel, console at http://127.0.0.1:8787
```
Tunnel setup takes ~30–120s with cover traffic on, with visible progress and fail-closed states. From the console run the three BNB flows (mainnet read, PancakeSwap quote, BSC testnet transfer with your own testnet key in `TESTNET_PRIVATE_KEY` or gitignored `data/.env.local`), integrity verification, Attack Simulation, and evidence anchoring. Sensitive operations require explicit confirmation. `npm run demo`, `npm run report`, and `npm run drill` reproduce the demo, routing report, and tunnel-recovery drill.

## D. Evidence package
- `data/routing-report.md` — four-part routing report (flows, source IP, bypass, latency with sample counts).
- `BUILD-LOG.md` — build, audit rounds, fixes, residual risks.
- Anchor tx: https://testnet.bscscan.com/tx/0xee2404f6db34ebb78e7144ef684e8310e4a6abc02634db8b56b8ee0ae2112788

## Honest limits
Nym reduces direct linkability between the user's network IP and RPC activity, but does not eliminate all traffic-correlation risks. RPC providers can still observe wallet addresses and request contents they receive. The egress guard is in-process, not a kernel firewall. Fixed-height proof depends on one free provider; unavailable proof returns UNVERIFIED. Cryptographic proof currently supports balance and token balance responses.
