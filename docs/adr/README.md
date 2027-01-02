# Architecture decision records

Each record states one decision, why it was made and what it costs. An accepted record's decision is never
changed; a later record supersedes it. An "As built" section may be appended to record how it was
implemented. New records take the next number.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-crypto-capabilities.md) | Crypto capabilities are asked, memoized per backend, and checked against what throws | Accepted |
| [0002](0002-delegation-not-subclassing.md) | Backends and adapters are final; extension is by delegation | Accepted |
| [0003](0003-tls-in-connectors.md) | TLS lives in connectors and listeners; DTLS is a datagram decorator | Accepted |
| [0004](0004-no-scheme-registry.md) | No scheme or transport registry: a sealed `Endpoint` and `Connector.schemes` | Accepted |
| [0005](0005-peer-link-seam.md) | One CoAP endpoint over an internal `PeerLink` seam for datagrams and connections | Accepted |
| [0006](0006-q-block.md) | Q-Block (RFC 9177) as sans-IO state machines, off by default, with kcoap's token, retry and lifetime policies | Accepted |
| [0007](0007-build-governance.md) | The build guards the architecture: common-only cores, ABI dumps, opt-in markers | Accepted |
| [0008](0008-fail-closed-message-security.md) | Fail-closed message security: resource access policies on the server, only verified responses acted on by the client | Accepted |
| [0009](0009-browser-topology-interop.md) | The browser topology is cross-tested through libcoap's own forward-proxy, with the device on the default port | Accepted |
| [0010](0010-server-side-tls.md) | Server-side TLS: termination at a reverse proxy now, a JVM SSLEngine listener later | Accepted; the listener is 0018 |
| [0011](0011-error-model.md) | One exception type per facade, under `KcoapException`; SPI signals translated at each layer's boundary; `@Throws` for Swift | Accepted |
| [0012](0012-configuration-shapes.md) | Builders for the two configurations that grow, named-argument constructors elsewhere, no endpoint DSL, explicit `Endpoint` classes | Accepted |
| [0013](0013-durable-state-is-the-applications.md) | Durable state is an SPI the application supplies: no default sequence-number store, recipes instead of store modules | Accepted |
| [0014](0014-shared-crypto-blocks.md) | Shared crypto building blocks (X.509, SEC1, ECDSA DER, key handles) live in kcoap-crypto; no kcoap-x509 module | Accepted |
| [0015](0015-randomness-by-layer.md) | Randomness by layer: the CoAP stack's own CSPRNG, the security layers' `CryptoBackend.randomBytes`; no public `SecureRandom` | Accepted |
| [0016](0016-bom-from-published-modules.md) | One version for every module through `kcoap-bom`, generated from the published modules and checked against them | Accepted |
| [0017](0017-own-cbor.md) | kcoap reads and writes its protocols' CBOR itself, without floats; applications use kotlinx-serialization-cbor for their payloads | Accepted |
| [0018](0018-tls-from-the-platform.md) | TLS for `coaps+tcp` from the platform: JSSE on the JVM and Android, client and server, in kcoap-transport-ktor | Accepted |
| [0019](0019-revocation.md) | Observations end when their security context or their permission does; the contexts that peers establish are bounded | Accepted |
| [0020](0020-response-cache.md) | The client's response cache is private, above message security, and keyed by security context | Accepted |
| [0021](0021-fresh-requests.md) | Resources may ask for fresh requests: shared random Echo values, for protected requests only, checked on every block | Accepted |
| [0022](0022-outer-blocks.md) | OSCORE messages that a proxy cut into Outer Blocks are put together in the CoAP stack, below message security, in places of their own | Accepted |
| [0023](0023-web-origins.md) | A WebSocket listener accepts web pages of its own origin, and others only from a list of origins | Accepted |
| [0024](0024-kotlin-archives.md) | One Kotlin archive per module for every target but the JVM, which Maven Central's limits ask for and which needs Kotlin 2.5 | Accepted |
| [0025](0025-post-quantum-in-common-kotlin.md) | ML-KEM and ML-DSA in common Kotlin in a module of their own, tested against Bouncy Castle, which stays the advice for the JVM and Android | Accepted |
| [0026](0026-forward-proxy.md) | The forward proxy is kcoap's own server and client, and what it may reach is the application's decision | Accepted |
| [0027](0027-oscore-rederivation.md) | OSCORE without stored state: new keys after a restart (RFC 8613 Appendix B.2), for clients that the application names; signaling messages stay unprotected | Accepted |
| [0029](0029-cwt-credentials.md) | Tokens (CWT) and COSE messages: the receiver's keys decide on the algorithm, and only the claims that a validator accepted authorize | Accepted |
| [0030](0030-observations-that-recover.md) | Observations over UDP register again after their Max-Age; `observeWithRetry`, `networkChanged` and `ReopeningTransport` for what the application has to decide | Accepted |
| [0031](0031-keys-in-key-stores.md) | Keys in key stores: one decorator and a key class per platform, `supports` from the software backend, and a `StoredKeyException` for what a store refuses | Accepted |
| [0032](0032-bodies-in-pieces.md) | Bodies in pieces: a `BodySource` that is read at any place to send, a `Flow` that sets the pace to receive, and the memory limits as Q-Block's window | Accepted |

No record has the number 0028. The full design these come from, with the review findings behind each, is in
[../target-architecture.md](../target-architecture.md). Every work package that settles a decision its §5 lists adds
a record (§4.1); 0011 to 0015 write down decisions that work packages A1 to D2 settled in code, and 0016 the BOM of
WP-C3. 0017 to 0021 come from the 0.2.0 review.
