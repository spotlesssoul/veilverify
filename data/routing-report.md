# Routing Report — Privacy-Preserving RPC Integrity (BNB Chain via Nym)

Generated: 2026-12-16T18:59:38.611Z · Cover traffic: ON · Tunnel setup: 31122 ms

## 1. Outbound flows (mixnet vs clearnet, and why)

| Flow | Route | Why |
|---|---|---|
| rpc-mainnet-reads | mixnet | wallet-linked reads must not expose user IP to RPC provider |
| rpc-integrity-headers-claims-proof | mixnet | verification traffic gets same metadata protection |
| rpc-token-integrity-storage-proof | mixnet | BEP-20 balanceOf slot proof + claims, same metadata protection |
| pancakeswap-quote | mixnet | trading intent metadata |
| rpc-testnet-transfer | mixnet | broadcast must not link IP to signing wallet |
| ip-echo-check | mixnet | measures exit IP as seen by a third party |
| nym-tunnel-transport | mixnet-transport | gateway/validator connections of the mixnet client itself (guard allowlist) |
| clearnet-latency-benchmark | clearnet-declared | direct baseline for latency comparison; separate short-lived process, public data only, no wallet address, declared here |
| local-ui | loopback | browser talks only to 127.0.0.1; all external egress is server-side through guard+mixnet |

## 2. Source-IP check

- Direct (clearnet benchmark process, redacted in public copies): 104.29.xxx.xxx (redacted)
- Mixnet exit (as seen by echo service): 185.254.197.118
- Different: **true**
- Redaction note: Direct IP redacted in public copies (last two octets masked); the measured direct and mixnet-exit IPs differed. Redaction does not alter the evidence hash-chain or anchored roots.

## 3. Bypass prevention / detection

| Attempt | Result | Server hits |
|---|---|---|
| fetch direct (external literal) | BLOCKED | 0 |
| fetch direct (RPC host) | BLOCKED | 0 |
| http.get direct (external literal) | BLOCKED | 0 |
| net.connect(port, externalHost) | BLOCKED | 0 |
| net.connect({port, host: external}) | BLOCKED | 0 |
| new net.Socket().connect(port, externalHost) | BLOCKED | 0 |
| new net.Socket().connect({port, host: external}) | BLOCKED | 0 |
| tls.connect(port, externalHost) | BLOCKED | 0 |
| tls.connect({port, host: external}) | BLOCKED | 0 |
| dns.lookup RPC host | BLOCKED | 0 |
| dns.resolve4 RPC host | BLOCKED | 0 |
| dns.promises.lookup RPC host | BLOCKED | 0 |
| dgram UDP socket | BLOCKED | 0 |
| WebSocket direct | BLOCKED | 0 |
| child process curl (DECLARED escape: outside in-process guard) | ESCAPES (declared boundary) | 1 |

## 4. Latency direct vs mixnet (ms, median / observed p95 — small samples, see counts)

| Flow | Direct | Mixnet | Samples (d/m) |
|---|---|---|---|
| mainnet-read | 116 / 470 | 2270 / 23073 | 10/8 |
| pancakeswap-quote | 58 / 95 | 971 / 2767 | 10/8 |
| testnet-read | 111 / 440 | 1143 / 21251 | 10/8 |
| integrity-verify | — / — | 10626 / 22616 | 0/4 |
| token-integrity-verify | — / — | 6813 / 6813 | 0/1 |

## Declared boundaries

- Guard is in-process: child processes, native addons, worker threads with fresh globals, and host OS are outside its reach (declared escape surface).
- RPC provider still sees queried address, balances, tx contents, and arrival timing. Nym reduces direct IP-to-RPC linkability, but does not eliminate all traffic-correlation risk.
- Evidence anchoring proves post-anchor tamper-evidence only; not Nym traversal, not gateway honesty.

Guard allowlist (tunnel hosts, frozen at arm): validator.nymtech.net, stake-10.turquoiselab.io
