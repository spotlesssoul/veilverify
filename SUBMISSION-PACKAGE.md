# VeilVerify — Submission Package (DRAFT)

Status per 2026-12-17 dini hari WIB: repo publik dan website sudah live
(https://github.com/spotlesssoul/veilverify, https://veilverify.vercel.app/,
audited baseline 82c5600 + friend-audit fix round (lihat BUILD-LOG), test 164/164, browser XSS/CSP 15/15). X thread, video, dan submission
HackQuest BELUM diterbitkan — menunggu persetujuan eksplisit operator per item.
Menunggu audit ulang teman operator sebelum video.
Identitas: spotlesssoul. Track: Nym — Network Privacy for Wallets, Apps and
Agents ($10.000). Deadline: 2027-01-16 06:59 WIB. Bobot juri terverifikasi
resmi: coverage 30% / routing report 25% / BNB functionality 25% / BNB stack 20%.
Proyek kedua: UI HackQuest menawarkan "Submit Another Project" dengan semua
track dapat dipilih; teks aturan organizer eksplisit tidak ditemukan.

## 1. Ketersediaan nama VeilVerify (cek langsung 2026-12-17)

| Kanal | Hasil | Bukti |
|---|---|---|
| GitHub user/org `veilverify` | Tidak ada (404 API user + org; search users total 0) | api.github.com/users/veilverify, /orgs/veilverify |
| GitHub repo `spotlesssoul/veilverify` | Belum ada (404); search repo in:name total 0 | api.github.com/repos/spotlesssoul/veilverify |
| X handle @veilverify | Tidak ditemukan (x.com/veilverify 404; search nihil) — sinyal, bukan bukti pasti bebas | curl + web search |
| veilverify.com | RDAP 404 Object not found (Verisign) — indikasi belum terdaftar | rdap.verisign.com |
| veilverify.app | RDAP 404 Not Found (Google Registry) — indikasi belum terdaftar | pubapi.registry.google |
| veilverify.xyz | RDAP 404 Object not found (CentralNic) — indikasi belum terdaftar | rdap.centralnic.com |
| veilverify.io | Inconclusive: rdap.org tidak punya layanan .io, RDAP langsung 403, whois port 43 reset | — |
| Kolisi web crypto | Tidak ada exact-match; tetangga konsep Ankr Verifiable RPC (vRPC, attested node) — beda mekanisme | web search |

Kesimpulan: tidak ada kolisi yang memblokir. RDAP 404 adalah indikasi kuat
belum terdaftar, bukan jaminan (premium/reserved mungkin). Tidak ada registrasi,
pembelian, atau pembuatan akun yang dilakukan. Bukan nasihat trademark.

## 2. Branding lokal (selesai)

- package.json name `veilverify`, README judul VeilVerify, UI title/H1 VeilVerify,
  BUILD-LOG diperbarui. Direktori lokal tetap `bnb-nym-integrity` (menghindari
  memutus path evidence); repo publik nanti `spotlesssoul/veilverify`.
- Logo: `assets/veilverify-logo.png` (perisai teal + centang, sama dengan website/console).
- Galeri HackQuest 1280x720: `assets/veilverify-gallery-1..4.png (SVG juga di repo; PNG untuk upload HackQuest)`.
- Test setelah rename: `npm test` 36/36 pass (historis; suite sekarang 164/164
  setelah perbaikan audit teman berulang, termasuk proxy DNS-rebinding HIGH).

## 3. Empat link wajib

1. **Codebase:** https://github.com/spotlesssoul/veilverify — LIVE (push
   terverifikasi, secret scan bersih, `data/.env.local` tidak ikut).
2. **App website:** https://veilverify.vercel.app/ — LIVE (Vercel Hobby).
   Catatan jujur:
   transport Nym berjalan di Node lokal; website publik adalah snapshot bukti
   terukur + Public Demo live verification via RPC langsung dari browser
   (NOT mixnet, provider melihat IP pengunjung) + Attack Simulation.
   Private Routing hanya di Local Console.
3. **X post/thread:** draft di §5, posting hanya setelah operator menyetujui teks final.
4. **Video pitch:** naskah/shot list di §6, direkam dari run nyata.

## 4. Draft field HackQuest (isi SEMUA field — pelajaran VeilPay)

- **Project Name:** VeilVerify
- **Project Logo:** assets/veilverify-logo.png
- **Images:** assets/veilverify-gallery-1..4.png (SVG juga di repo; PNG untuk upload HackQuest) (4/4)
- **Project Intro (≤200):** "Protect the route. Verify the response. BNB Chain RPC through the Nym mixnet, with balances proven against stateRoot — a manipulated supported balance is rejected; unavailable proof is UNVERIFIED." (hitung ulang saat input)
- **Sector:** DeFi / Privacy / Infrastructure (pilih maks yang relevan)
- **Tech Stack:** JavaScript (Node.js ESM), Solidity, Nym mixnet, BNB Smart Chain, viem
- **Project Link:** https://github.com/spotlesssoul/veilverify
- **Website/MVP:** https://veilverify.vercel.app/
- **X:** spotlesssoulhq (username) + URL thread di deskripsi
- **Demo/Pitch Video:** URL YouTube (setelah rekam)
- **Team Intro (≤200):** "Spotlesssoul is a solo builder focused on privacy-preserving blockchain applications and security. VeilVerify was built end-to-end during the BNB Privacy Hackathon."
- **Wallet:** connect oleh operator sendiri (klaim hadiah) — jangan dilewati.
- **Deployment Details:** Ecosystem BNB Smart Chain, Testnet,
  Contract 0xd38eed8dc13ef330405cc69b676ba86f535aebcd (EvidenceAnchor)
- **Progress During Hackathon:** "Built VeilVerify end-to-end during the hackathon: Nym mixnet transport with fail-closed egress guard, tiered response-integrity verifier (multi-provider, header agreement, eth_getProof vs stateRoot, BEP-20 storage-slot proofs), Attack Simulation, hash-chained evidence anchored on BSC testnet, 4-part routing report from real runs, 164 automated tests."
- **Fundraising Status:** "No fundraising. Independent hackathon project."
- **Prize Track:** Nym — Network Privacy for Wallets, Apps and Agents

### Deskripsi (draft)

Most privacy-RPC tools stop at hiding your IP. But the RPC provider — or a
gateway in front of it — can still lie: return a fabricated balance that
passes format validation. VeilVerify closes that gap.

Nym protects the route. VeilVerify verifies the integrity of what comes back.

- Route privacy (Local Console): BNB Chain RPC traffic from the local console goes through the Nym mixnet,
  fail-closed. If the tunnel dies, requests fail — no silent clearnet
  fallback. An in-process egress guard blocks direct connection attempts
  before they leave the process (boundary declared honestly: child
  processes, native addons, worker threads with fresh globals, pre-armed
  sockets, other programs, and the host OS are outside its reach; the one
  declared clearnet exception is the separate latency-benchmark process,
  public data only). The public website's Public
  Demo is explicitly NOT mixnet: it queries RPC providers directly from
  the browser, providers see the visitor IP and queried address, and it
  makes no Private Routing claim.
- Response integrity: balances are verified in tiers at a fixed finalized
  block — multi-provider comparison, independent header agreement (identical
  block hash + stateRoot), then EIP-1186 Merkle proof verified locally
  against the agreed stateRoot. Native BNB and BEP-20 balanceOf (storage-slot
  proof) are covered. A manipulated claim is REJECTED; missing proof or
  insufficient independence is UNVERIFIED, never silently "verified".
- Attack Simulation: one button manipulates a provider's balance claim
  (+100 BNB, declared). The verifier rejects it against the proven balance
  and shows why. Judges can falsify us via the built-in declared manipulations and the repo tamper test suite; arbitrary custom-provider injection is not a UI feature.
- Evidence: executed flows, verdicts, and policy decisions that complete the
  logging path enter a hash-chained log; the root is anchored on BSC testnet (EvidenceAnchor
  0xd38eed8dc13ef330405cc69b676ba86f535aebcd, root + count only — no
  addresses or payloads onchain). Anchoring proves the anchored evidence-log root/count was not
  altered after anchoring (the routing report itself is not hashed into the anchor); it does not by itself prove mixnet traversal.
- Routing report: generated from real runs — outbound flows mixnet vs
  clearnet with reasons, source-IP comparison, bypass tests, latency for
  three-plus real flows with and without the mixnet.
- BNB flows end-to-end: mainnet balance/token reads, PancakeSwap quote,
  BSC testnet transfer with local signing and receipt cross-checked across two testnet providers before CONFIRMED — all via
  the mixnet. Mainnet is read-only; no mainnet keys or funds.

Honest limits: historical state proofs currently depend on one free public
endpoint; when proof is unavailable the product says UNVERIFIED. A consistent
single liar supplying both header and proof is mitigated by multi-provider
header agreement; shared-upstream/collusion risk remains and is declared.
Tunnel setup takes ~30-120s; positioning is non-time-critical agent/treasury
use, not trading. Testnet receipt confirmation requires two distinct testnet
endpoints to agree (single-provider receipt is UNVERIFIED); both endpoints
could still share upstream infrastructure. The egress guard is in-process
only (see boundary above).

Links: codebase, website, X thread, video (diisi setelah terbit).

## 5. Draft thread X (persetujuan operator sebelum posting)

1. Nym protects the route. VeilVerify verifies the integrity of what comes
   back. Our BNB Privacy Hackathon entry for the Nym track: BNB Chain RPC
   through the mixnet — and balances proven, not trusted. 🧵
2. Hiding your IP is not enough. An RPC provider can return a fabricated
   balance that passes format checks. VeilVerify verifies responses in tiers:
   multi-provider comparison, header agreement, Merkle proof vs stateRoot.
3. Attack Simulation: we manipulate a provider's claim by +100 BNB. The
   verifier rejects it against the proven balance and shows why. Falsify us.
4. Fail-closed by design: tunnel dies, requests fail. No silent clearnet
   fallback. Routing report shows flows, source-IP, bypass tests, latency.
5. Evidence is hash-chained and anchored on BSC testnet — root only, no
   addresses or payloads onchain. Honest limits included in the README.
6. Built by spotlesssoul. Code, demo, video: [links]

## 6. Video pitch — naskah & shot list (rekam run nyata, ±2-3 menit)

1. (0:00) Judul VeilVerify + tagline. Masalah: provider bisa berbohong.
2. (0:20) Start demo, progres tunnel Nym, exit IP ≠ direct IP.
3. (0:50) Tiga flow BNB via mixnet: saldo mainnet, quote PancakeSwap,
   transfer testnet + receipt.
4. (1:20) Integritas VERIFIED tier proof (native + USDT storage-slot).
5. (1:45) Attack Simulation: klaim +100 BNB → REJECTED + alasan.
6. (2:10) Routing report 4 bagian + evidence chain + anchor testnet.
7. (2:35) Batas jujur + penutup + link. Tanpa nama asli di layar/overlay.

## 7. Checklist sebelum submission (gate operator)

- [ ] Persetujuan nama final + (opsional) klaim domain/handle
- [ ] QA ulang: npm test, demo run segar, routing report terbaru, klaim = bukti
- [x] Push repo publik spotlesssoul/veilverify (cek tidak ada kunci/.env)
- [x] Deploy website, cek live
- [ ] Rekam + upload video, cek tidak ada nama/email asli di frame
- [ ] operator setujui teks thread X, lalu posting
- [ ] Isi semua field HackQuest termasuk logo/galeri/team/wallet/deployment
- [ ] operator setujui paket final persisnya → baru Submit Another Project (Nym)
