# BUILD-LOG — VeilVerify (directory: bnb-nym-integrity)

Track: Nym — Network Privacy for Wallets, Apps and Agents ($10,000).
Deadline 2027-01-16 06:59 WIB. Positioning: "Nym protects the route.
Our product verifies the integrity of what comes back."
Status note (updated): repo + website published; X/video/HackQuest submission pending approval. Judging weights 30/25/25/20 later verified live on HackQuest. Identity: spotlesssoul only. Entries below are chronological; early entries describe state at that time.

## 2026-12-17 — Milestone 1: P0+P1 core built and verified live

Built (~1,700 LOC own code; no competitor code copied):
- P0 transport manager (warm tunnel, progress states, fail-closed,
  supervisor process-recycle), egress guard with frozen allowlist,
  flow registry + 4-part routing report generator, 3 BNB flows.
- P1 tiered response-integrity verifier + Attack Simulation,
  evidence hash-chain + BSC testnet anchor contract + verifier CLI.
- P2 minimal agent policy at enforcement point (allowlist/limits),
  decisions logged to evidence. P3 extension/OHTTP skipped per plan.
- Local demo UI (loopback only): tunnel progress, Attack Simulation,
  flows, routing report, evidence views.

Verified by actually running (2026-12-17 WIB):
- `npm test`: **25/25 pass** — guard bypass suite (8 attempts BLOCKED,
  0 server hits; child-process escape asserted as declared boundary),
  verifier tamper cases on a real WBNB proof fixture (tampered node,
  fabricated root, pruned proof, manipulated claim, header disagreement,
  proof-unavailable → UNVERIFIED), evidence chain tamper/reorder,
  policy, EvidenceAnchor contract on local EVM.
- `npm run bench` (declared clearnet): direct IP 104.29.xxx.xxx (redacted);
  latency medians mainnet-read 164ms, quote 121ms, testnet-read 466ms.
- `npm run demo` (cover traffic ON): tunnel ready 51.6s (other runs
  58.8s, 72.3s, 87.7s); mixnet exit IP 195.35.9.142 ≠ direct;
  mainnet read + PancakeSwap quote via mixnet OK (~417 USDT/BNB);
  integrity **VERIFIED** tier 3 (4-provider header agreement + proof);
  Attack Simulation **REJECTED** (manipulated +100 BNB claim caught
  against proven balance, reason shown, evidence recorded).
- Testnet transfer via mixnet CONFIRMED (0.0001 tBNB, local signing):
  tx 0xca15fae89833a98a51bbf428adb76f2cd190f269995a5df9fa522c5a73aae500,
  block 148855869, receipt 0x1. Second demo transfer:
  tx 0xbbf6d3c4e6984523aa6a755a8823a1a3a7d48318f2ba37aedf6939ce9d77d1d9.
- EvidenceAnchor deployed BSC testnet:
  0xd38eed8dc13ef330405cc69b676ba86f535aebcd
  (deploy tx 0x20a6e2612f09711c8c290cb22b3f060fc51fb22933a93ce86c4b3b32e9a8ad5b).
  Roots anchored: count 7 tx 0x9078ddae…09a0 block 148855895;
  count 15 tx 0xa61e9d915c0cef3ac12c401526861fac755e2a806479b032a6b3fae782615115
  block 148856577. `isAnchored` re-verified via independent direct RPC.
  Wallet after spend: ~0.00986 tBNB remaining (of 0.01 from operator).
- Server smoke: UI + /api/status progress states + /api/flows +
  /api/report.md all served; guard armed with frozen allowlist.
- Evidence chain: 16 records, `npm run verify-evidence` ok.
- Routing report generated at data/routing-report.md (4 parts).

Known issues / honest limits:
- Integrity verify latency 8–24s (48.club header slow; BlastAPI proof
  dependency). Provider timeouts/parallelism tuning still needed.
- Mixnet latency samples per flow still thin (1/run); need repeated
  samples for credible median/p95 in final report.
- Guard allowlist includes this machine's egress-proxy host (environment
  artifact, declared in Spike 2); judge machine will differ.
- HackQuest verification (child research, HACKQUEST-VERIFY.md):
  deadline + 4 required links + Nym challenge verified from official
  sources; judging weights 30/25/25/20 and second-project eligibility
  NOT verified from public pages — needs live-browser read of HackQuest
  track/Rules tabs before submission. Do not claim weights as official.

Remaining work:
1. Hardening: parallel provider fetch + per-provider timeouts, retry
   policy, tunnel-death recovery drill via supervisor, repeated latency
   sampling, BEP-20 balanceOf storage-proof slot mapping.
2. Name decision + collision/domain check (VeilRoute/GhostRPC both dead).
3. HackQuest live verification of weights + second-project rule.
4. Submission package (after operator approval): repo, website, video,
   X thread — none started.
5. P2 policy expansion only if hardening done (calldata inspection +
   simulation at signing boundary).

## 2026-12-17 — Milestone 2: hardening + name check

Implemented and verified live:
1. **Parallel verifier**: finalized-height race; headers+claims+proof
   concurrent; JSON-RPC batch per provider (all 4 support it); per-provider
   timeouts (header/claim 20s, proof 45s); proof retry x1 on transport
   error only; quorum cut-off (proof + >=2 agreeing headers + >=2 claims,
   1.5s grace, slow providers recorded as excluded). Timing (direct,
   declared clearnet, public data): serial median 21.4s (19.5/21.4/23.6)
   -> parallel+batch+quorum median 11.6s (5.4/11.6/13.9, incl. one
   UNVERIFIED from BlastAPI proof socket failure after retry; providers
   degraded during measurement: publicnode rate-limit, BlastAPI drops).
   Via mixnet in demo: integrity 14.5s/6.8s/5.7s (median 6.8s vs 24.3s
   single milestone-1 run), all VERIFIED tier 3. Proof fetch itself
   (BlastAPI 4.8-12.5s direct) is now the floor.
2. **Latency sampling**: samples persist in data/latency-samples.json
   across recycles; demo runs flows x6 total + integrity x3; bench direct
   x10. Routing report regenerated from real run: direct medians
   116/58/111ms, mixnet medians mainnet-read 1959ms, quote 1042ms,
   testnet-read 976ms, integrity 6750ms (samples d/m 10/6, 10/6, 10/6,
   0/3). Drill added 2 more flow samples afterwards (persisted).
3. **Tunnel recovery drill PASS** (`npm run drill`,
   data/recovery-drill.json): tunnel ready 38.0s, flow OK, tunnel killed
   -> flow during outage failed TRANSPORT_NOT_READY (fail-closed, no
   clearnet), supervisor recycled (exit 75), new tunnel ready 22.0s,
   recovery kill->ready 24.1s, flow after recovery OK.
4. **BEP-20 storage-slot proof**: slot indices verified live
   (scripts/find-token-slot.mjs): USDT balanceOf mapping index 1, WBNB
   index 3 — storage value equalled balanceOf(burn) exactly. Verifier now
   proves stateRoot -> token storageRoot -> balanceOf slot; demo via
   mixnet: USDT balanceOf(burn) VERIFIED tier 3 in 6.8s. Tamper tests on
   real USDT proof fixture (test/fixtures/usdt-proof.json).
5. **QA**: `npm test` 36/36 pass (11 new: parallel timing, timeout,
   quorum exclusion, proof retry, slot derivation, token judge/tamper/
   end-to-end fixture). Evidence chain 39 records verify ok. Demo exit 0:
   attack REJECTED, transfer CONFIRMED tx 0x3447999e…71e5 block
   148858307, anchor ANCHORED tx 0xee2404f6…2788 block 148858323.
   Guard allowlist serialization fixed ([object Object]/empty hosts
   filtered); demo allowlist clean: validator.nymtech.net,
   nym-exit.motomoto.supermeia.com. UI gained USDT storage-proof button.

Name check (research only, nothing registered):
~/workspace/research/bnb-privacy-2-nym/NAME-CHECK.md — recommend
**VeilVerify**, fallback VeriVeil, then VeilAttest. VeilRoute rejected
(layered collision: Cosmos proposal + commercial SDK + proxy extension).
Domain availability inconclusive from this environment (synthetic DNS);
registrar/GitHub/X direct check still needed before locking. Not legal
trademark advice.

Remaining:
1. Name decision by operator + direct registrar/GitHub/X check before locking.
2. HackQuest live verification (weights + second-project rule) — parent.
3. More integrity/token samples for p95; provider degradation watch
   (publicnode rate limit, BlastAPI socket drops -> UNVERIFIED path seen).
4. Submission package after operator approval: repo, website, video, X.
5. Optional P2 expansion: calldata inspection + simulation at signing.

## Branding VeilVerify (2026-12-17, pilihan operator)
- Cek langsung: GitHub user/org veilverify 404, repo spotlesssoul/veilverify
  belum ada, X @veilverify tidak ditemukan (404), RDAP veilverify.com/.app/.xyz
  404 (indikasi belum terdaftar), .io inconclusive. Tidak ada kolisi memblokir;
  tidak ada registrasi/pembelian/akun dibuat.
- Branding lokal diterapkan: package.json, README, UI title/H1, logo + 4 galeri
  di assets/. Direktori tetap bnb-nym-integrity.
- npm test setelah rename: 36/36 pass.
- Draft paket submission: SUBMISSION-PACKAGE.md (belum diterbitkan apa pun).

## Publication QA (2026-12-17)
- Fresh QA: npm test 36/36 pass; verify-evidence ok (39 records); local UI smoke started, tunnel registration began.
- Secret scan: no private key/seed/token in repo; testnet key lives outside repo (data/.env.local or TESTNET_PRIVATE_KEY env, both gitignored); key-loading external spike path removed; .env.example added.
- Website demo built at site/index.html (landing + evidence + routing report + attack simulation + honest limits; mixnet runs in local Node app).
- BLOCKED publication: GitHub connector create_repository returned 403 "Resource not accessible by integration" for spotlesssoul/veilverify (repo confirmed absent before/after). Needs repo creation via GitHub web in operator's browser, then snapshot push of 44 text files (manifest ~/workspace/projects/veilverify-paths.bin; PNG assets excluded by connector UTF-8 limit, SVG logo included).
- BLOCKED Vercel deploy: Vercel connector not_connected. Needs operator to connect Vercel connector or import repo in Vercel web (root directory: site). No card/purchase.

## Dashboard redesign audit (2026-12-17, konsep operator)
Gap UI lokal (public/) vs konsep Privacy & Integrity Console:
- Satu halaman kartu bertumpuk; tidak ada sidebar 5 menu (Dashboard,
  Private Routing, Response Integrity, Evidence Center, Attack Simulation).
- Tidak ada status cards (Routing/Integrity/Evidence/Policy) yang terikat
  data nyata; status hanya pill tunnel/guard/cover/evidence-count.
- Logo VeilVerify tidak tampil di UI lokal sama sekali.
- Private Routing tidak punya panel IP comparison/latency/coverage/bypass
  sebagai halaman; routing report hanya tabel ringkas + JSON mentah.
- Response Integrity tidak menampilkan block hash/stateRoot/providers/
  proven balance terstruktur; hasil hanya verdict + JSON mentah.
- Evidence Center tidak menampilkan hash-chain records/root/anchor tx
  terstruktur; hanya JSON mentah.
- Attack Simulation hanya fake-balance; invalid proof/forked header/
  tunnel failure belum ada di UI (tunnel failure ada sebagai drill CLI).
- Tidak ada Recent Security Events dari evidence chain nyata.
Gap site/ landing vs konsep: bahasa visual lama (emas dominan, satu kolom),
angka terukur sudah jujur tapi tanpa struktur console/status cards.
Aturan kejujuran redesign: semua indikator terikat data terukur nyata atau
status eksplisit not-run/UNVERIFIED; tanpa klaim 100% coverage / All Systems
Healthy kecuali cek nyata lulus; logo = VeilVerify emas belah-ketupat+centang,
bukan perisai teal konsep.

## Dashboard redesign implemented (2026-12-17, konsep operator)
- UI lokal jadi Privacy & Integrity Console: sidebar Dashboard / Private
  Routing / Response Integrity / Evidence Center / Attack Simulation,
  status cards terikat data nyata (Routing PROTECTED hanya saat tunnel
  ready+guard armed; Integrity dari verdict sesi/evidence terakhir atau
  NOT RUN; Evidence ANCHORED dari anchor-state; Policy dari config nyata).
  Tanpa klaim 100% coverage / All Systems Healthy. Logo VeilVerify emas
  belah-ketupat+centang (bukan perisai teal konsep).
- Private Routing: IP comparison terukur, guard/tunnel panel, flow registry,
  bypass table, latency median/p95 dari routing report.
- Response Integrity: verdict terstruktur (block hash, stateRoot, providers,
  proven balance, reasons); verdict terakhir dari evidence ditampilkan
  berlabel sesi lalu bila belum run.
- Evidence Center: chain root, anchor tx BscScan, kontrak, tabel records.
- Attack Simulation 4 varian: fake-balance, invalid-proof (byte proof
  dibalik lokal), forked-header (hash/stateRoot provider dimanipulasi lokal),
  tunnel failure drill fail-closed + recycle. Semua manipulasi declared.
- Site landing diselaraskan bahasa desain console; angka hanya terukur.
- Verifikasi live: tunnel ready 35.9s cover ON; integrity VERIFIED tier 3
  block 0x8542673 22.6s (3 provider); attack invalid-proof REJECTED tier 3
  5.8s (4 provider, MPT invalid). npm test 36/36. Screenshot nyata app
  berjalan: assets/console-{dashboard,routing,integrity,evidence,attack}.png
  (Playwright headless, data live saat capture).

## Website console revision (2026-12-17)
- Public site redesigned to match operator's concept layout exactly: sidebar, TESTNET/Live/Export topbar, Security Overview, 4 status cards with sparklines from real latency samples, Private Routing world-map panel, Response Integrity, Evidence Center, Recent Security Events, Attack Simulation + banner. Logo follows concept (teal shield-check) per operator override.
- All values measured evidence snapshot (routing report 2026-12-16T18:59Z); pill reads "Measured evidence snapshot", not All Systems Healthy. Coverage 100% = 6/6 wallet-linked registry flows via mixnet, declared clearnet benchmark + loopback excluded.
- Attack Simulation runs in-browser keccak+RLP+MPT verification against real WBNB proof fixture (fake balance / invalid proof / forked header REJECTED; tunnel failure from drill evidence). SPA detail views for all 5 nav items. Export Report downloads routing+evidence JSON.
- npm test pass (fail 0). Screenshot assets/site-console-concept.png (local, PNG not pushed).
- Website audit fixes (operator approved): prominent measured-snapshot banner, UTC clock (no Live), measured-run labels on network dots, visitor-IP clarification, snapshot verdict labels on cards, functional Guest User menu (Local session · No account; session export/clear, Security & Privacy modal, GitHub; no fake sign-in/profile), Export Report toast with filename, hash routing per page, coverage definition + p95 prominent, sparkline/sidebar overlap fixes, map endpoint labels, consistent icons. Tests 36/36, secret scan clean, pushed commit 241f349, Vercel live verified (Guest User/UTC clock/snapshot banner present). Screenshot assets/site-audit-fixed.png.

## External audit P0 fixes (2026-12-17, friend's static audit via operator)

- **P0-1 guard bypass: REAL, reproduced, fixed.** In product mode
  (allowLoopback), `new net.Socket().connect(port, externalHost)` bypassed
  the armed guard: wrappers checked only arg[0], numeric port read as
  127.0.0.1. net.connect/tls.connect port-first were caught only by the
  internal normalized Socket call. Fix: `hostsOfArgs()` normalizes every
  signature (port-first, options, URL, unix path, Node normalized array),
  unknown shapes default-deny; dns.resolve/resolve4/resolve6 +
  dns.promises also guarded. Regression `test/guard-signatures.test.mjs`
  (product mode, TEST-NET literal, 0 listener hits; loopback still works).
  Bypass evidence regenerated: 14 attempts BLOCKED 0 hits + declared
  child-process escape.
- **P0-2 local server hardening.** Host loopback check (rebinding),
  cross-origin POST rejection, random per-process session token required
  for state-changing POSTs (injected only into same-origin UI), explicit
  `{confirm:true}` for transfer/anchor/recycle/drill-kill, UI confirm()
  prompts. `test/server-security.test.mjs`; live smoke: cross-origin 403,
  no-token 403, rebinding Host 403, UI token present, tunnel setup still
  progresses through the hardened guard.
- **P0-3 single dated dataset.** `scripts/sync-snapshot.mjs` recomputes
  latency from raw samples and writes one snapshot to
  `data/snapshot.json`, site embedded data, README table, and
  routing-report.json/.md. Measured snapshot 2026-12-16T18:59:38Z:
  mainnet-read mixnet median 2270ms, quote 971, testnet-read 1143,
  integrity 10626 (older 1959/1042/976/6750 figures were an earlier
  snapshot). Site: Measured/Simulated/Recorded/Live indicators, Attack
  Simulation labels (browser proof simulation / recorded tunnel drill /
  live in local app), narrowed claim wording, prominent BlastAPI
  fixed-height proof dependency, routing-report .md download, snapshot
  date per panel.
- Tests: 47/47 pass.

## Audit round 2 (2026-12-17, operator: continued audit before video)

Deep audit, all units. Hypothesis -> local reproduction -> fix + regression
(`test/audit2-regressions.test.mjs`, 9 tests; suite 56/56).

Fixed (reproduced first):
- **Guard lookup-rebinding bypass (P1):** `net.connect({host:'localhost',
  lookup})` connected to 127.0.0.2 under armed guard. Custom
  lookup/dispatcher/createConnection options now rejected when armed.
  http2.connect explicitly wrapped (was blocked only via internal socket).
  All dns.resolve* variants + promises wrapped (query-name exfil channel;
  only resolve/4/6 were guarded). Fetch redirect to external, 0.0.0.0,
  IPv4-mapped IPv6, integer-IP forms verified BLOCKED 0 hits.
- **Verifier quorum holes (P1):** VERIFIED was possible with zero claims
  compared, and duplicate same-provider headers/claims counted as quorum.
  Now: distinct-provider dedupe, hex64 header validation, malformed
  claims treated as errors (no throw), VERIFIED requires >=2
  distinct-provider claims matching proof. Valid account-absence proof
  now proves balance 0 (was REJECTED). RLP account field validation.
  Token slot proof: exact key match only (no storageProof[0] fallback).
  Finalized height: median of providers answering in grace window
  (single fast liar no longer dictates height).
- **Policy (P1):** negative value passed, float threw, zero-address and
  calldata to any contract allowed. All deny cleanly now; checkRpc wired
  into transport.rpc/rpcBatch (was dead code).
- **Receipt status (P1):** reverted tx (status 0x0) was reported
  CONFIRMED/ANCHORED. Now FAILED_REVERTED / DEPLOY_FAILED.
- **Anchor verification (P1):** anyone can anchor any root; bare
  isAnchored proved nothing about the anchorer. checkAnchored now
  compares getAnchor anchorer+count against the local record.
- **Evidence canonicalization (P2):** NaN hashed as null, undefined as
  literal; canonical() now rejects non-finite/undefined/BigInt.
- **Server (P2):** GET /api/report wrote files (state change via GET) —
  persist only from CLI; cross-port loopback Origin rejected; body cap
  hard-enforced; error paths sanitized. Transport: 2MB RPC response cap,
  JSON-RPC id/result validation. Site snapshot embed escapes `<`.

Remaining risks (documented, not fixed):
- Guard remains in-process: child processes, native addons,
  worker_threads with fresh globals, pre-arm established sockets/UDP,
  and deliberate in-process code using captured originals are outside the
  boundary (declared). DNS rebinding of allowlisted tunnel hostnames
  themselves is a resolver-trust assumption.
- Fixed-height proof still depends on one free provider (BlastAPI);
  colluding/shared-upstream providers can still agree on a false root —
  mitigated by header agreement, not eliminated. Quorum cut-off can
  exclude slow honest providers (recorded, never silent).
- Evidence chain truncation is detectable only against an anchored
  root+count; concurrent multi-process appends could fork the chain
  (single-process product path; supervisor+CLI simultaneously not
  supported). Anchor contract is permissionless by design (see above);
  latestRoot can be overwritten by anyone — consumers must use
  getAnchor + anchorer check, not latestRoot.
- Supervisor restart loop is unbounded (backoff capped 30s); session
  token is readable by any local process that can fetch the UI page
  (loopback trust boundary). npm audit unavailable in this environment
  (registry policy 403) — dependency CVEs unverified this round.
- Latency tail: integrity p95 remains ~10x median on small samples.

## Audit round 3 — friend re-audit of commit 593fb3a (2026-12-17)

Friend confirmed VV-01/02/04/05/06/07 fixed in source; raised VV-03,
VV-08..VV-14. All addressed this round; suite 56 -> 67/67
(`test/audit3-regressions.test.mjs`, 11 new tests).

| ID | Finding | Verdict / evidence |
|---|---|---|
| VV-03 | DNS test coverage narrower than claim | FIXED: table-driven test, every `dns.resolve*` + `reverse` callback and `dns.promises.*` variant blocked when armed |
| VV-08 | Fetch redirect per-hop not explicitly validated / no regression test | REPRODUCED-THEN-FIXED: socket wrapper already blocked the external hop (0 hits), but implicit. Guard fetch now follows redirects manually, validates every Location against the allowlist before dialing (max 10 hops, credential headers dropped cross-origin). Regression: allowlisted server 302 -> external counting server = 0 hits + GUARD_BLOCKED; loopback redirect still followed (200) |
| VV-09 | DOM XSS: unvalidated provider blockHeight -> innerHTML, session token in meta | FIXED defense-in-depth: canonical JSON-RPC quantity validation for finalized height, header number/hash/stateRoot, balance/balanceOf claims, proof balance/nonce/codeHash/storageHash/nodes; malicious `<img onerror>` number => UNVERIFIED and payload absent from verdict object; dashboard escapes verdict fields and numeric-coerces all provider/API numbers in innerHTML |
| VV-10 | No CSP on local server | FIXED: per-process nonce CSP (`default-src 'none'`, script/style nonce-only, connect-src self, frame-ancestors none); inline handlers from injected markup cannot execute |
| VV-11 | README 47 vs BUILD-LOG 56 tests | FIXED + re-synced after this round: README/site/submission package all 67/67 |
| VV-12 | "No data sent" / "nothing here identifies you" too absolute | FIXED wording: no wallet/RPC data submitted; hosting connection metadata may be visible; page asks for no identity |
| VV-13 | p95 from tiny samples presented as benchmark | FIXED labels: "observed p95 — small samples" on site, README, routing report (integrity n=4, token n=1 called out) |
| VV-14 | Generic RPC could send raw tx bypassing policy | FIXED: `eth_sendRawTransaction` removed from generic allowlist and hard-rejected in checkRpc/rpc/rpcBatch; only `transport.sendSignedTransaction` egresses raw tx, decoding it and requiring exact expected chainId/to/value/calldata + checkTransfer policy (anchor deploy/call explicitly scoped). Tests: generic rejected, mismatch rejected pre-network, exact match passes gate then fails closed without tunnel |
| Block context | header.number / proof context not verified | FIXED: headers whose number != fixed height cannot anchor trust; proof address/storage-slot/height context validated and provider roles (finalized/headers/claims/proof) recorded in verdict |

Remaining declared limits unchanged: in-process guard boundary,
single free fixed-height proof provider (BlastAPI), shared-upstream
residual risk, small latency samples.

## Final hardening — release candidate gate (2026-12-17, baseline 2107b50)

No new features. Two optional-validation gaps closed + browser XSS proof:
- P0 header validation: `validHeaders()` now REQUIRES valid blockHeight
  and a valid canonical `number` on every header, numerically equal to
  the fixed height; missing/invalid/mismatched headers are excluded from
  quorum, fail-closed (UNVERIFIED). Regression FH-A..F in
  `test/final-hardening.test.mjs` (incl. mixed quorum, insufficient
  quorum, case normalization; leading-zero quantities are non-canonical
  JSON-RPC and rejected consistently).
- P1 proof address: `validateProofContext()` now REQUIRES a valid
  `address` matching the request case-insensitively; missing/invalid/
  mismatch rejected pre-verification (INVALID_PROOF_ADDRESS /
  PROOF_ADDRESS_MISMATCH), no silent substitution. Regression FH-PA..PF.
  No block-height field required in eth_getProof responses (protocol);
  height binding via request parameter + agreed header stateRoot.
- P1 browser XSS E2E: `npm run test:browser`
  (`scripts/xss-browser-test.mjs`) runs the real dashboard in headless
  Chromium (CDP, no new dependency) against a mock API with XSS payloads
  in status/tier/blockHeight/hash/stateRoot/balance/provider/reasons/
  evidence/report fields: sentinel `__xssExecuted` stays false, CSP
  header nonce == document nonce, inline handlers blocked, external
  counting server 0 hits, clean fixture renders VERIFIED. 10/10 PASS.
  One more unescaped field found+fixed: anchor `blockNumber` numeric-coerced.
- Website wording audited: no absolute "No data sent"/"identifies you"
  claims; privacy statement states no wallet/RPC data submitted, hosting
  connection metadata may be visible, static snapshot + local simulation.
- Regression audit: fetch redirect, DNS, raw-tx boundary, local API,
  egress guard suites all re-run green. Status semantics: VERIFIED only
  via judge tiers above; PROTECTED only when tunnel ready + guard armed
  (measured run); ANCHORED only on successful receipt (revert =>
  FAILED_REVERTED), anchorer+count checked, never latestRoot alone.
- Full suite: 80/80 pass, 0 skipped (Node v24.22.1). Browser test 10/10.
Residual risks unchanged and declared: in-process guard (child process/
native addon/worker thread/pre-armed sockets outside boundary), single
free fixed-height proof provider (BlastAPI), shared-upstream/collusion,
small latency samples (observed p95), permissionless anchor contract,
loopback session-token trust boundary, npm audit unavailable in this
environment (registry 403) so dependency CVEs unverified.
Feature freeze after this gate: only proven critical bugs, each with
regression re-run.

## Final limited patch — finalized quorum (2026-12-17, baseline c830dc0)

Friend final-audit P1: `fetchFinalizedHeight()` could accept a finalized
height from a single provider within the grace window (median of one),
after which later header agreement could produce VERIFIED without
finality ever being quorum-proven. Fixed with limited scope, no new
features:
- `fetchFinalizedQuorum()`: >=2 DISTINCT providers must agree on the
  same finalized tuple (number+hash+stateRoot). No quorum => UNVERIFIED,
  fail-closed, no single-provider fallback, nothing else fetched.
  One short retry round lets providers one finalized block apart
  converge; persistent disagreement stays UNVERIFIED.
- Subsequent header quorum is bound to the agreed finalized tuple
  (number+hash+stateRoot), not just the number: a same-height header
  disagreeing with the tuple => REJECTED (fork/lying provider). Proof
  is verified against the tuple stateRoot. Judge functions refuse a
  single-provider finalized tuple outright.
- Regression FQ-A..E in `test/finalized-quorum.test.mjs`: single
  provider, tuple disagreement, rogue fast provider choosing an
  unfinalized block (honest quorum wins / no quorum => UNVERIFIED),
  tuple-bound header quorum, valid balance + token balance still
  VERIFIED with quorum.
- Wording: "only the IP-to-wallet-activity link is broken" replaced
  (site, local dashboard, routing report) with: Nym reduces direct
  IP-to-RPC linkability, but does not eliminate all
  traffic-correlation risk.
- Full suite 86/86 pass, 0 skipped (Node v24.22.1); browser XSS 10/10;
  evidence chain valid (41 records). Test counts synced 86/86 in
  README/site/submission package.
Feature freeze stands: only proven critical bugs with regression re-run.

## Windows path bug (2026-12-17, found by operator's laptop test)
operator ran the suite independently on Windows: 85/86 — evidence test failed
with `C:\C:\veilverify-main\data` because DATA_DIR used URL `.pathname`
(`/C:/...` on Windows). Supervisor had the same pattern. Fixed both with
`fileURLToPath` (src/config.mjs, src/supervisor.mjs); suite back to 86/86.
Proven critical bug under feature freeze; pushed with operator's approval.

## Startup syntax bug (2026-12-17, found by operator's laptop test)
After the Windows path fix (86/86 on his laptop), `npm start` failed:
apostrophe in "user's" inside a single-quoted string in src/report.mjs,
introduced by the deployment wording patch; unit suite stayed green
because no test imported report/server modules. Fixed wording to
"the user network IP"; added test/startup-modules.test.mjs importing
src/report.mjs and syntax-checking every src module without starting
the tunnel. Suite now 87/87; counts synced README/site/submission.
Proven critical bug under feature freeze; pushed with operator's approval.


## Local console UI alignment (2026-12-17)
- Local console (`public/index.html`) rebuilt on the exact public-site design system (sidebar/topbar/cards/panels/icons/logo, all 5 pages, hash routing, Guest User menu). Only the data source differs: live local API states (tunnel/guard/policy/this-session verdict) labeled LIVE, recorded local measurements/evidence labeled RECORDED, NOT RUN where no data exists. No website snapshot numbers are presented as local live data.
- CSP nonce, escaping, session token and confirm gates preserved; no verifier/guard/transport logic changed. Tests 87/87, browser XSS 10/10.

## Wallet address input + cleanup (2026-12-17, limited freeze opening)
- Local Console and public website share wallet/token input UI. Local = Live via Nym mixnet; public = Public Demo direct browser RPC, explicitly NOT mixnet/Private Routing, provider sees visitor IP. Address format+EIP-55 checksum validated pre-network; chosen address used for native BNB, BEP-20 balanceOf (known slots USDT/WBNB), and Attack Simulation; no silent fixture substitution; no valid proof => UNVERIFIED; address not anchored by the demo; RPC providers receive it and may log it under their own policies. No verifier/quorum/proof/evidence-schema change.
- Default timeouts raised from operator laptop live test: header/claim 20s->60s, proof 45s->90s.
- Personal-name scrub in current files (operator/spotlesssoul only).
- Suite 94/94, browser XSS 10/10.
- Audit-fix round (browser audit): direct IP redacted in public snapshot/routing report/repo copies with evidence-integrity note; page-specific header badges (Public Demo mainnet/not-mixnet vs measured snapshot vs local live); snapshot dots amber; Protected wording past-tense measured run on public; explicit unanchored evidence count; softened address-logging wording; VERIFIED result green success styling.

## Friend audit fixes (post 2da6cbd)
- Privacy modal corrected: snapshot/fixture simulation local vs Public Demo live direct-browser RPC (provider sees IP + queried address, may log). Stale "no wallet/RPC submitted / static snapshot" wording removed site-wide.
- BEP-20 empty-wallet default holder unified to BURN on Public Demo and Local Console, labeled in UI.
- Behavior regression tests (test/wallet-input-behavior.test.mjs): mock-RPC capture proves chosen address reaches balance/token-slot/proof on both interfaces, bad checksum rejected pre-network, empty=BURN, proof unavailable UNVERIFIED, fake balance REJECTED. Suite 104/104, browser 10/10.
- Public Demo RPC timeout 30s -> 60s; timeout UNVERIFIED wording states timeout is availability, not proof/address wrong.


## Re-audit fbf0972 fixes

- Public Demo header disagreement at fixed height now REJECTED (3+1 fork and 2-2 split regression-tested), matching Local Console T2 rule.
- Valid absence proof (empty account/slot) proves 0; incomplete proof UNVERIFIED; never liar accusation for zero-balance wallets.
- Footer honest boundary mentions Public Demo live direct RPC; token proof-unavailable timeout wording aligned.
- Submission package: JavaScript, 104 tests, Public Demo note; teal-shield logo/gallery regenerated (PNG local for HackQuest upload, SVG in repo).


## Deep whole-audit round

- Guard: all destination fields checked (hostname/host/address/servername), dns.Resolver + setServers blocked armed, pre-arm UDP socket send blocked armed.
- Anchor/transfer: tx hash computed locally, receipt hash/from/to verified, only ANCHORED entries stored, gas/fee cap, no authorization/access/blob fields, anchor selector checked.
- Server: header gate before body, malformed JSON 400, spend mutex, supervisor circuit breaker + SIGTERM forwarding, corrupt evidence/anchor/report files quarantined/tolerated, config validated, direct IP redacted in status/report/export.
- Public Demo parity: embedded MPT node committed content only (splice regression), true finalized-tuple quorum with retry, canonical claim validation, mandatory proof address/storage key, pubRpc status/id/size/redirect checks, run-id stale guard.
- Docs/coverage/status wording corrected; coverage denominator is wallet-linked registry flows. Suite 107/107, browser 10/10. Residual: in-process guard boundary (child/native/worker), loopback-access = operator, single free historical proof provider, npm audit registry 403 (CVE status unverified), PNG assets local (SVG in repo; connector snapshot is UTF-8 only).

## Re-audit round 52a9653 → deep parity fix (2026-12-17)
- HIGH closed: Public Demo fixed-height quorum bound to finalized tuple;
  deviating header REJECTED (mock regressions: finalized X/all Y, colluding
  2+proof Y with honest timeout).
- Local incomplete proof = UNVERIFIED (distinct from invalid = REJECTED);
  pubRunId per-output stale guards on all returns/catch; guard pre-arm
  custom-DNS Resolver blocked incl. allowlisted names, resolveTlsa +
  lookupService wrapped; corrupt evidence prefix preserved + quarantined,
  corrupt anchor state explicit-reset only (quarantine preserved), UI
  banners dashboard + Evidence Center; bench/measureIps redact IP on write
  IPv4+IPv6, different computed pre-redaction; receipt CONFIRMED/ANCHORED
  requires two testnet providers agreeing + CREATE-derived address +
  eth_getCode; submission §4 qualified Local Console vs Public Demo,
  honest limits aligned.
- Parity: fixture attack verdicts derived not hardcoded, token account
  absence proven-0 both interfaces, proof-context validation, RLP
  canonical/bounds/trailing, pubRpc jsonrpc/size validation, esc single
  quote, dashboard tier derived from data.
- Residuals declared: guard in-process boundary, BlastAPI single free
  historical-proof endpoint, shared-upstream/collusion, testnet receipt
  two-endpoint agreement (shared upstream possible), collection-strategy
  differences public vs local (timeouts/retries), dependency CVE status
  unverified (registry 403 in build env; operator npm install reported
  2 high — details pending).
- Tests: 119/119, browser XSS 10/10.

## BEP-20 token-path fix round (live defect at d94b254, 2026-12-17)
- Root causes: Public Demo PUB_SLOTS WBNB key hand-lowercased with a typo
  (…baebb2… vs …baebf2…) so WBNB in any case was "unknown slot"; and
  eth_getProof slot derivation padded the 0x-prefixed holder to 66 chars
  then sliced 2, leaving an 'x' nibble -> NaN byte -> BigInt(NaN) throw
  on every token run incl. default USDT. Old harness masked NaN via
  Uint8Array.from stub keccak; regression harness now uses real site
  keccak/hb/hexOf.
- Fix: slot-map keys derived from checksummed constants (both
  interfaces), single pubMappingSlot derivation reused for request /
  context / verification, hb/hexOf reject non-hex/non-byte input.
- Deep token audit both interfaces, Mediums fixed same round: token
  account absence => UNVERIFIED (slot absence still proves 0), pinned
  USDT/WBNB codeHash (mismatch => UNVERIFIED, not liar accusation),
  proof metadata bound to proven account/storage values, duplicate
  storage entries rejected, canonical height, stale run does not
  disclose wallet/token in claim/proof requests, failed claims
  disclosed, base-units wording, named proof provider; local:
  malformed header types no longer crash quorum collection, stale
  verdict cleared on error, verdict panel shows token/holder/slot,
  unknown-token verdict shape + evidence parity, non-string address /
  non-object body rejected, deriveMappingSlot input validation.
- Residuals: no eth_chainId binding (hardcoded BSC endpoints trusted),
  claim counting includes non-quorum providers (disclosed in verdict),
  extra unconsumed proof nodes ignored, single free proof provider.
- Tests: 131/131, browser XSS 10/10.

## Browser-audit fix round (91f2741 defects, 2026-12-17)
- CRITICAL Public BEP-20 storage proof INVALID 8/8: storage trie key is
  keccak(slot); site passed raw slot bytes to verifyProofKey (expects
  pre-hashed key; local verifier useKeyHashing:true). Fix keccak(slotKeyBytes).
  Regression: real captured USDT proof through real site code VERIFIED,
  tampered node REJECTED. Live run: USDT + WBNB VERIFIED tier 3.
- Minor: Escape closes modal/menu, clear session, invalid-hash notice,
  dashboard copy, sticky sidebar, toast, npm wrap, Enter submits,
  BscScan tx/contract labels, evidence show-all.
- Deep interactive audit High/Medium fixed same round: double-submit lock
  + specific confirms, stale/cross verdict separation, polling refresh,
  preserved outputs, wallet sync, structured errors, site escaping +
  href validation, modal a11y, mobile layout, snapshot cards derived,
  export checks. Chromium harness 23/23.
- Local console E2E defects: legacy anchor-state (no anchorer field)
  loaded as corrupt -> anchorer optional-if-present; tunnel setup had
  no timeout (gateway hang = starting forever) -> TUNNEL_SETUP_TIMEOUT_MS
  default 180s, supervisor recycle on timeout.
- Tests: 134/134, browser XSS 10/10.

## Visual re-audit fix round (2458d15 defects, 2026-12-17)
- Sidebar Protected card clipped at 1910x877 with no scroll (site + local):
  flex-column children shrank below content (`.protected` overflow:hidden
  zeroes its flex min-height) instead of the sidebar scrolling. Fix:
  `.side>*{flex:0 0 auto}` + compact sidebar spacing at max-height 920px;
  sidebar scrolls when content still exceeds the viewport.
- Empty amber verdict bars after Clear session, persisting on reload:
  clear emptied innerHTML but left inline `display:block` on `.atkout`.
  Fix: clear sets `display:none`; `.atkout:empty`/`pre:empty` never render.
- Deep visual audit (Chromium harness `scripts/visual-regression.mjs`,
  84/84): 7 viewport sizes incl. 125%/150% zoom equivalents, all 5 pages,
  modal/menu/Escape, clear+reload both interfaces. Extra defect found and
  fixed same round: guest menu off-screen at mobile width -> fixed sheet.
- Tests: 142/142, browser XSS 10/10, visual regression 84/84.

## Windows laptop test fix round (138/142 on Node 22 Windows, 2026-12-17)
- fsync EPERM: evidence append + anchor save fsynced a read-only fd, which
  Windows rejects. Fix: write+fsync on the same append/write handle.
- dns.promises.resolveTlsa absent on Node 22 Windows: guard already
  feature-detects; test now feature-detects too (absent API cannot egress).
- Pre-arm Resolver child test cwd used URL .pathname (`/C:/...` invalid on
  Windows): fileURLToPath. Same fix in scripts/recovery-drill.mjs spawn path.
- Tests: 142/142.

## Tunnel reliability + npm audit fix round (2026-12-17)
- Repeated 180s tunnel setup timeouts (Windows x3, VM gateway hang):
  gateway registration succeeded, failure was IPR handshake — first
  candidate timed out ~12s, rotation then stalled for the remaining
  budget because no per-attempt bound was set. Fix: explicit
  iprAttemptTimeoutMs=15s, iprMaxAttempts=12, connectTimeoutMs=20s,
  overall budget 240s, optional NYM_PREFERRED_IPR/GATEWAY pinning
  (opt-in only), setup diagnostics in status/UI, supervisor recycle
  backoff + recycle count. Cover traffic stays ON, fail-closed unchanged.
- Local verification: tunnel READY 34.4s + mixnet fetch OK; product
  transport READY 36.0s cover ON guard armed, RPC block via mixnet OK.
- npm 2 high severity: tmp@0.2.6 (CVE-2026-49982 path traversal,
  via solc devDependency) pinned to 0.2.7 via overrides; solc compile
  verified. Registry audit endpoint is 403 in build env, so post-fix
  audit count must be confirmed on operator machine.
- Tests: 146/146, browser XSS 10/10.

## Tunnel hang deep investigation (2026-12-17, Windows log)
- Operator Windows: gateway websocket + registration OK, then silent
  stall >240s before IPR auto-discovery; recycle repeated. VM
  experiments (debug on): silent phase between 2nd gateway websocket
  and IPR discovery measured 62s on one gateway vs ~6s on others;
  cover/Poisson on/off did not explain it — gateway lottery. Node
  storage is in-memory per process (fresh identity each recycle), so
  stale storage was ruled out; but smolmix clientId defaults to the
  shared constant 'smolmix-wasm' for every process/user.
- Fix: unique per-process clientId (NYM_CLIENT_ID override), overall
  setup budget 240s -> 150s so a stalled gateway recycles sooner for
  a fresh draw, IPR attempts 8x15s inside budget, phase diagnostics
  (getTunnelState poll + status), NYM_DEBUG=1, recycle backoff cap 5s.
  Cover ON and fail-closed unchanged.
- VM verification: product transport READY 16s, RPC via mixnet OK.
  Tests: 148/148.

## Parallel tunnel race (2026-12-17, judge UX)
- Operator verdict: multi-minute tunnel setup fails judging. Redesign:
  supervisor races 3 candidate server processes (ephemeral ports,
  unique client ids, cover ON, guard armed), first ready tunnel wins
  and serves via loopback proxy on 8787, losers killed; candidate
  stalled pre-IPR-discovery redrawn at 40s phase deadline, 75s budget;
  progress page answers immediately with phase/elapsed, actions locked
  until winner ready, no clearnet fallback.
- VM measurement honesty: race runs this evening produced NO winner
  in 105-125s — every gateway websocket opened but registration never
  finished (also single-candidate), while earlier same-day single
  setups were READY 16s/31s/36s/52s. Suspected gateway-registration
  degradation or per-IP throttling after many attempts; validator API
  reachable. Race bounds the tail when gateways work; it cannot create
  availability the network does not have. Retest on operator Windows
  (fresh draw) required.
- Tests: 153/153.

## Friend audit 82c5600 fix round (2026-12-18)
- HIGH closed: supervisor proxy validates original Host (loopback +
  public port) and Origin/Referer (same-origin http loopback) BEFORE
  rewriting to winner origin; DNS-rebinding regression tests.
- Mediums closed: finalized same-height dissent observed (incl. grace
  window) => REJECTED local + Public Demo, never ignored on later
  timeout; candidate redraw fast-exit backoff + circuit; redactIp
  idempotent (no double-redaction loss in routing report); corrupt
  anchor-state stays blocked until explicit confirmed reset (no silent
  fresh start on second call); malformed receipt blockNumber =>
  BROADCAST_UNVERIFIED_RECEIPT, never post-broadcast throw; docs synced
  (164 tests, browser 15/15, receipt two-provider trust model, JUDGE
  baseline pinned 82c5600, npm ci); public website CSP meta (script/
  style hashes, connect-src pinned to 4 RPC hosts, no inline handlers)
  + XSS harness now covers public site; dashboard snapshot cards derive
  PROTECTED (measured)/ACTIVE (measured) with declared child-process
  boundary instead of CHECK SNAPSHOT/UNKNOWN underclaim.
- Tests: 164/164, browser XSS/CSP 15/15.
