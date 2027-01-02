# Roadmap

kcoap is built bottom-up: each layer is complete and tested against RFC vectors before the next one
depends on it. Interop with libcoap and libedhoc runs as soon as a layer can talk to them. The
[checklist](checklist.md) has every requirement with its status; [target-architecture.md](target-architecture.md)
has the refactoring work packages (WP-…) and the roadmap features E1 to E11 named below. The numbers of the
milestones are identifiers, so the ones still open (12, 13) keep theirs.

## Done

| # | Milestone | Modules | Verified by | State |
|---|---|---|---|---|
| 1 | Foundations: logging, hex, coverage rule, `KcoapException` | `kcoap-common`, build | unit tests | done |
| 2 | Crypto seam: async SPI with capability questions, AES-CCM, HKDF, SHAKE256/KMAC256, SEC1, ECDSA DER, X.509 parsing and path validation; X25519, Ed25519, P-256/384 | `kcoap-crypto`, `kcoap-crypto-default`, `kcoap-crypto-testsuite` | RFC 3610, 5869, 7748, 8032, 8613 C, FIPS 202, SP 800-185, Bouncy Castle; the conformance suite on every target | done; the platform's certificate validators open (13) |
| 3 | CBOR and COSE | `kcoap-cbor`, `kcoap-cose` | RFC 8949 A, RFC 9052 C, RFC 8392 A, RFC 8613 C.4, RFC 9529 | done, with strict decoding ([ADR 0017](adr/0017-own-cbor.md)), COSE messages for one signer or recipient and CBOR Web Tokens; a `cnf` with an Encrypted_COSE_Key open (checklist foundations-2) |
| 4 | Post-quantum backends: ML-KEM, ML-DSA, from Bouncy Castle on the JVM and Android, and in common Kotlin on every target (E3) | `kcoap-crypto-bc`, `kcoap-crypto-pq` | FIPS 203/204 vectors (NIST ACVP) and Wycheproof's through the conformance suite; the two against each other | done ([ADR 0025](adr/0025-post-quantum-in-common-kotlin.md)); nobody outside has audited `kcoap-crypto-pq` |
| 5 | CoAP messages and codecs (UDP and RFC 8323 framing), options, URIs, link format | `kcoap-coap-message` | RFC 7252, 8323, RFC 8613 C, RFC 6690 §5; fuzzing | done |
| 6 | EDHOC: methods 0–3, suites 0–6 and 24, the post-quantum suite -24 (KEM and ML-DSA), EAD, exporter | `kcoap-edhoc` | RFC 9529 traces (both roles, §4 invalid messages), libedhoc live (both roles, suites 0, 2, 4, 24, -24) | done; suite 25 and C509 credentials open |
| 7 | OSCORE: context, protect/verify, replay window, Observe, B.1.1, B.1.2, B.2 | `kcoap-oscore` | RFC 8613 C, libcoap live | done |
| 8 | CoAP endpoint: messaging, exchanges, client and server API, block-wise, Observe, UDP transport | `kcoap-coap`, `kcoap-transport-ktor`, `kcoap-testkit` | unit tests on a simulated network, libcoap both ways | done, with a response cache in the client ([ADR 0020](adr/0020-response-cache.md)) and a forward proxy ([ADR 0026](adr/0026-forward-proxy.md)); multicast open, and of proxying the cache and HTTP |
| 9 | EDHOC over CoAP and the RFC 9668 combined request | `kcoap-edhoc-oscore` | RFC 9668 Figure 4, full-stack tests, aiocoap and Californium live (both roles), the browser topology through libcoap's proxy | done for the forward flow, with the combined request's fallbacks; the reverse flow open |
| 10 | Interop harness: libcoap, libedhoc, aiocoap and Californium in containers | `interop/` | CI | live harnesses done (libcoap CoAP, OSCORE, Q-Block, TLS; libedhoc EDHOC incl. post-quantum; aiocoap CoAP, OSCORE and EDHOC over CoAP; Californium EDHOC over CoAP); byte-exact oracles planned |
| 11 | TCP and WebSocket transports (RFC 8323), the browser targets (`js`, `wasmJs`) | `kcoap-coap`, `kcoap-transport-ktor`, `kcoap-transport-ktor-websocket(-server)`, build | RFC 8323 figures, in-memory and loopback tests, libcoap both ways over TCP and WebSockets; the common tests on Node.js and in headless Chrome and Firefox | done |
| 14 | Q-Block (RFC 9177), off by default, with Observe and under OSCORE | `kcoap-coap`, `kcoap-oscore` | every figure of RFC 9177 on virtual time, soaks at 10 % and 30 % loss, libcoap 4.3.5b both ways | done (QB-0 to QB-7) |
| 15 | Fail-closed message security, server address verification and resources that ask for fresh requests | `kcoap-coap`, `kcoap-oscore`, `kcoap-edhoc-oscore` | `AccessPolicyTest`, `UnverifiedResponseTest`, `AmplificationTest`, `RequestFreshnessTest`, libcoap | done ([ADR 0008](adr/0008-fail-closed-message-security.md), SRV-1; [ADR 0021](adr/0021-fresh-requests.md), V2-M) |
| 16 | Universal by design: the refactoring plan's API-breaking work packages (A1–A5, B1–B3, C1–C3, D1, D2, W1) | every module | ABI dumps, `verifyCommonOnly`, the conformance suite, `ExchangeConformanceTest`, the Swift smoke test | done: the [release freeze](releasing.md#release-freeze) list is complete |
| 17 | TLS: `coaps+tcp` on the platform's TLS on the JVM and Android, client and server; `coaps+ws` clients on the WebSocket engine's TLS | `kcoap-transport-ktor`, `kcoap-transport-ktor-websocket` | libcoap 4.3.5b on OpenSSL, JSSE | done (WP-T1, V2-J; [ADR 0018](adr/0018-tls-from-the-platform.md)), `coaps+tcp` also on Android emulators; a proxy terminates TLS for `coaps+ws` servers and on native ([ADR 0010](adr/0010-server-side-tls.md)) |
| 18 | Platform checks: Android API level 26, Swift from a framework, one version through a BOM, consumers from Maven Local, a browser bundle budget | build, `samples/android-consumer`, `samples/jvm-consumer`, `samples/js-consumer`, `kcoap-swift-smoke`, `kcoap-bom` | `checkAndroidApi`, the CI `android`, `android-device`, `jvm-consumer`, `js-consumer` and `apple` jobs, `verifyBomConstraints`, `verifyKcoapFromBom`, `checkBundleSize` | done (PL-1, PL-2, D2, C3, P1), with kcoap's tests on Android emulators at API levels 26, 29, 33 and 36; no physical device yet |
| 19 | Server hardening: bounds in total and per peer against spoofed floods, 4.29 Too Many Requests and a client retry-after helper, sequence tokens on TLS connections | `kcoap-coap`, `kcoap-coap-message`, `kcoap-testkit` | `SpoofedFloodTest` (up to 2 000 forged sources, a real client served), `TooManyRequestsTest`, `RetryAfterTest`, `SessionTokenTest`, libcoap's client receiving a 4.29 | done (SRV-2); rate limiting stays the application's (RFC 8516 §3) |
| 20 | The first release, 0.1.0: every published module and `kcoap-bom`, signed with the release key, with the last CoAP work package, WP-B4 (errors and observability) | every published module, `kcoap-bom` | the release workflow (run 42298365400): the whole CI workflow on the tag, the artifacts on Maven Central and GitHub Packages, the GitHub Release | done on 2026-11-06; the API reference deployed when its job ran again ([releasing](releasing.md#after-the-release)) |
| 21 | 64-bit ARM Linux, for gateways such as a Raspberry Pi: the target `linuxArm64` (E5) | every module that builds for `linuxX64`, `samples/kmp-consumer` | the same tests as on `linuxX64`, on an ARM server in the CI `linux-arm64` job (`scripts/linux-arm64-tests`), the sample on the published archives among them | done; tested in an emulator on x64 before the pull request, and on the ARM server from there on; not run on a Raspberry Pi or another board |
| 22 | The release candidate 0.2.0-rc1, on GitHub Packages only ([ADR 0024](adr/0024-kotlin-archives.md) for its archives) | every published module, `kcoap-bom` | the release workflow (run 52994351113): the whole CI workflow on the tag, the artifacts on GitHub Packages, a sample built from there, the GitHub Release, the API reference | done on 2026-12-31; not on Maven Central, so the upload there is still untested with the `.kar.xz` archives |

## Next

In order, as far as the order is known:

1. **Platforms.** A run on physical phones, an iPhone among them; a JS facade and npm package (PL-4); the Apple
   facade and XCFramework for Swift-only apps (E4, kcoap-apple); what is left of the mobile lifecycle helpers (E9), a
   keepalive policy that depends on the battery; a Network.framework adapter (E10).
2. **Crypto.**

   | # | Item | Modules | Verified by | State |
   |---|---|---|---|---|
   | 13 | Certificate validators on the platform's own trust store (JVM `CertPathValidator`, Android, Apple `SecTrust`), behind `CertificateValidator` | `kcoap-crypto` | the same fixtures | todo. `X509PathValidator` in common code is done (E2): it takes explicit trust anchors, and has no revocation and no RSA |

   Keys in key stores are done (E7, [`kcoap-crypto-keystore`](../kcoap-crypto-keystore/README.md)), and wait for a run on
   hardware: a phone, a Secure Enclave, a token. Message-level AES-CCM on WebCrypto only if a browser benchmark asks for
   it (E8).
3. **The rest of the RFCs.** The open MUSTs the [checklist](checklist.md#biggest-gaps) lists in order:
   multicast (RFC 7252), the companions' gaps, EDHOC's reverse flow and suite 25;
   each lands with its libcoap or libedhoc cross-test.
4. **Large bodies and proxies.** Streamed bodies beside the `ByteArray` API (E6). A kcoap server can front browsers now
   (E11 in part, [ADR 0026](adr/0026-forward-proxy.md)): from WebSockets, TCP or UDP to devices on UDP. HTTP on the
   client's side (RFC 8075) and a cache in the proxy only if somebody needs them.

## Last: DTLS

| # | Milestone | Modules | Verified by | State |
|---|---|---|---|---|
| 12 | DTLS 1.2 (E1): a sans-IO engine in common Kotlin on `CryptoBackend` (record layer, handshake, cookies, PSK, raw public keys, certificates, Connection ID), a `DatagramSecurity` that drives it, the `coaps` scheme lifted for a transport that runs it; then PSK and raw public keys over TCP in the same engine | `kcoap-dtls` | libcoap with five DTLS backends, Bouncy Castle `bctls` as a differential oracle, DTLS-Fuzzer | last, by decision; the endpoint already follows the rules DTLS needs ([architecture](architecture.md#dtls)), and `coaps` is refused until then |

DTLS 1.3 (RFC 9147) follows only when deployed devices need it; the engine interface does not change.

## Post-quantum

libedhoc implements the KEM-based ephemeral exchange of draft-ietf-lake-pqsuites with ML-KEM-512 and ML-DSA-44 as its
private suite -24. kcoap models the ephemeral exchange as a strategy (Diffie-Hellman or KEM), so the same Initiator
and Responder run both; `CipherSuite.SUITE_PQC_1` mirrors libedhoc's suite. It runs on every target with
`kcoap-crypto-pq`, kcoap's own ML-KEM and ML-DSA in common Kotlin, and on the JVM and Android also with Bouncy Castle's
from `kcoap-crypto-bc`; both interoperate with libedhoc's liboqs-based suite -24 in both roles. Without one of the two
EDHOC leaves suite -24 out, because the backend answers `supports` with no. Platform APIs may add the algorithms through
the same capability mechanism (JDK 24's JCA, OpenSSL 3.5, CryptoKit, WebCrypto), but CryptoKit has no ML-KEM-512 or
ML-DSA-44, the parameter sets of suite -24, so Apple targets need the common code even then.

Not planned yet: SLH-DSA (FIPS 205), hybrids of ML-KEM with a classical key exchange, and further post-quantum suites of
EDHOC, which wait for the draft.
