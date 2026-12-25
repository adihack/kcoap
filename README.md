<div align="center">

<img src="docs/assets/kcoap-logo.svg" alt="kcoap logo" width="112" height="112">

<h1>kcoap</h1>

<p><strong>CoAP, OSCORE and EDHOC for Kotlin Multiplatform</strong></p>

<p>
  <a href="https://github.com/adihack/kcoap/actions/workflows/ci.yml"><img src="https://github.com/adihack/kcoap/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <a href="https://kotlinlang.org"><img src="https://img.shields.io/badge/Kotlin-2.4.21-7F52FF?logo=kotlin&amp;logoColor=white" alt="Kotlin 2.4.21"></a>
  <a href="#platforms"><img src="https://img.shields.io/badge/platforms-JVM%20%7C%20Android%20%7C%20Apple%20%7C%20Linux%20%7C%20Web-0B6E79" alt="Platforms: JVM, Android, Apple, Linux, Web"></a>
</p>

<p>
  <a href="https://kcoap.dev">Website</a> ·
  <a href="docs/getting-started.md">Getting started</a> ·
  <a href="docs/README.md">Documentation</a> ·
  <a href="docs/guide-client-server.md">Guide</a> ·
  <a href="docs/platforms.md">Platforms</a> ·
  <a href="docs/rfc-compliance.md">RFC compliance</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="SPONSORS.md">Sponsor</a>
</p>

</div>

kcoap™ implements CoAP, OSCORE and EDHOC once, in common Kotlin, for Android, iOS, JVM servers, Linux
gateways, browsers and Node.js. It aims at complete compliance with the published RFCs and checks its
parts against the RFCs' own test vectors where they exist and in live interop with libcoap, whose
maintainers include RFC authors, and libedhoc.

> **Do not use 0.1.0.** Version 0.2.0 closes more than 30 weaknesses in it ([changelog](CHANGELOG.md)).

## What works and what does not

CoAP clients and servers work over UDP, TCP and WebSockets, with OSCORE for message security and EDHOC for the keys.
Know this before you build on it:

- **There was no independent security audit.** kcoap is tested against the RFCs' vectors, other implementations, Project
  Wycheproof's cases and its own fuzzers. It has one maintainer.
- **The API may still change.** Until 1.0, a minor release may break it. Every breaking change is in the changelog with a
  migration note ([versioning](docs/versioning.md)).
- **There is no DTLS, so no `coaps://`.** Over UDP, OSCORE protects the messages.
- **TLS depends on the platform.** `coaps+tcp` has a client and a server on the JVM and Android, with certificates only.
  Linux native and Apple have none, so a server there needs a proxy that ends TLS. `coaps+ws` is for clients: by default
  on Apple and in browsers, elsewhere with an `HttpClient` of yours that checks the server's name
  ([TLS per runtime](docs/platforms.md#tls-support-per-runtime)).
- **Certificates in EDHOC** can be pinned or validated up to an authority of yours. RSA is not supported, and
  [revocation is not checked](kcoap-crypto/README.md#certificates).
- **Bodies are held in memory as a whole**, up to 1 MiB unless you allow more. There is no streaming.
- **Post-quantum EDHOC** runs on the JVM and Android only.
- **Missing from the RFCs:** proxying and multicast in CoAP, Appendix B.2 of OSCORE, the reverse message flow and CWT
  credentials in EDHOC. The [tables below](#protocol-support) and the [checklist](docs/checklist.md) have the rest.

## Highlights

- **RFC vectors, byte for byte.** Every OSCORE vector of RFC 8613 Appendix C; both EDHOC traces of
  RFC 9529, in both roles, and all of its invalid messages; the combined request of RFC 9668 Figure 4;
  73 example messages of RFC 7252, 7641, 7959 and 8323.
- **Live interop in both roles.** CI runs kcoap as client and as server against libcoap 4.3.5b (UDP,
  TCP, WebSockets, OSCORE, Q-Block), and as Initiator and as Responder against libedhoc, for every suite
  and method both implement. EDHOC over CoAP with the combined request of RFC 9668 runs against Eclipse
  Californium and aiocoap. The upstream deviations found on the way are listed in
  [interop](interop/README.md) and pinned by tests where they can be.
- **Post-quantum EDHOC.** The KEM-based key exchange of draft-ietf-lake-pqsuites, as libedhoc's
  private suite -24 (ML-KEM-512, ML-DSA-44), runs on the JVM and Android, on ML-KEM and ML-DSA checked
  against NIST's ACVP vectors, and live against libedhoc's liboqs build in both roles.
- **Q-Block (RFC 9177).** Client and server, with Observe and under OSCORE, over UDP, TCP and
  WebSockets. Every figure of the RFC replays as a test on virtual time, and soaks run at 10 % and 30 %
  loss. Off by default ([ADR 0006](docs/adr/0006-q-block.md)).
- **Fail-closed message security.** By default a server with OSCORE refuses unprotected requests
  before any handler, buffer or observation sees them, and a client acts only on responses it verified
  ([ADR 0008](docs/adr/0008-fail-closed-message-security.md)).
- **Sans-IO protocol code behind interfaces.** State machines take bytes and time and return
  bytes and timers, so each layer is tested with fixed vectors on virtual time; sockets live in thin
  adapters. All cryptography goes through one `CryptoBackend`, so keys can live in a secure element, and
  transports, credential resolution, EAD, logging sinks and interceptors are interfaces with defaults
  ([architecture](docs/architecture.md)).
- **Every target from one code base.** The same common tests pass in CI on the JVM, Linux, macOS, the
  iOS simulator, on JS and Wasm in Node.js, Chrome and Firefox, and on Android emulators from API level 26 on, where
  apps use the JVM artifacts.

## Protocol support

States follow the [checklist](docs/checklist.md), which names every open item and its next step;
[RFC compliance](docs/rfc-compliance.md) has the detail section by section.

| Protocol | RFC | State | Verified by |
|---|---|---|---|
| CoAP over UDP: messaging, client and server, options, URIs, conditional requests | 7252 | partial: proxying (§5.7) and multicast (§8) to do; DTLS (§9) last | per-section unit tests and end-to-end runs on a simulated lossy network; libcoap both directions |
| Link format, `/.well-known/core` | 6690 | done | RFC 6690 §5 examples; libcoap discovery both directions |
| Observe | 7641 | partial: a client does not register again when Max-Age ends (MAY, §3.3.1) | `ObserveTest`, `RevocationTest`, `ObservationContextTest`; libcoap over UDP, TCP and WebSockets |
| Block-wise transfers | 7959 | partial: a notification does not keep to the block size that a proxy asked for under OSCORE | `BlockwiseTest`, `BlockwiseConformanceTest`; libcoap both directions |
| Q-Block | 9177 | done, off by default; §4.8 (multicast) and §8–9 (proxies) not applicable | every figure of §10 and Appendices A–B on virtual time; soaks at 10 % and 30 % loss; libcoap 4.3.5b both directions over UDP, TCP and WebSockets |
| FETCH, PATCH, iPATCH | 8132 | done | `BodyFormatTest`, `FetchBodyTest`, `RequestResponseTest`, `ObserveTest`; libcoap both directions |
| No-Response | 7967 | done | `NoResponseTest`, `RequestResponseTest`, `EdgeCaseTest`; libcoap as the server |
| Echo, Request-Tag | 9175 | done: address verification against amplification, opt-in for single responses; resources that ask for fresh requests (§2.3) | `MessageSecurityTest`, `BlockwiseTest`, `AmplificationTest`, `RequestFreshnessTest`, `EchoReuseTest`; libcoap |
| Hop-Limit | 8768 | partial: the option and 5.08 exist; the processing belongs to proxies, which kcoap does not have yet | `CoapModelTest` |
| CoAP over TCP and WebSockets: CSM, Ping/Pong, Release, Abort, BERT, Observe | 8323 | partial: `coaps+tcp` on the JVM and Android only, client and server, with certificates; `coaps+ws` as a client only, on the ktor engine's TLS where it authenticates the server (by default Apple and browsers; on the JVM with an application's `HttpClient`); both cross-tested ([platforms](docs/platforms.md#tls-support-per-runtime)) | RFC 8323 figures byte for byte; in-memory and loopback tests; libcoap both directions over TCP and WebSockets |
| OSCORE | 8613 | partial: protected signaling over TCP, proxies, HTTP and Appendix B.2 to do | every Appendix C vector byte for byte; libcoap both directions, raw and through the stack |
| EDHOC: methods 0–3, suites 0–6 and 24 | 9528 | partial: suite 25, CWT and C509 credentials to do | both RFC 9529 traces byte for byte, all §4 invalid messages; libedhoc and Californium both roles |
| Post-quantum EDHOC: KEM-based key exchange (private suite -24) | draft-ietf-lake-pqsuites §3 | done (JVM, Android) | round trips with real ML-KEM and ML-DSA; libedhoc (liboqs) both roles |
| EDHOC over CoAP, EDHOC→OSCORE, combined request | 9528 App. A, 9668 | partial: forward flow and combined request work end to end, also through a proxy that fragments them; reverse flow (App. A.2.2) to do | RFC 9668 Figure 4 byte for byte; full-stack tests; aiocoap and Californium both roles |
| ML-KEM, ML-DSA | FIPS 203, 204 | done (JVM, Android) | NIST ACVP vectors |
| DTLS 1.2 | 6347, 7925, 9146 | interfaces only; the engine comes last | — |

## Installation

kcoap is on Maven Central: `dev.kcoap:<module>:<version>`, under the verified `dev.kcoap` namespace. In
your build, import the bill of materials `kcoap-bom`, which gives every kcoap module the same version, and
name the modules without one:

```kotlin
// build.gradle.kts
repositories {
    mavenCentral()
}

dependencies {
    implementation(platform("dev.kcoap:kcoap-bom:0.1.0"))
    implementation("dev.kcoap:kcoap-coap")            // CoAP client and server
    implementation("dev.kcoap:kcoap-transport-ktor")  // UDP and TCP sockets
    implementation("dev.kcoap:kcoap-crypto-default")  // the platform's cryptography
    implementation("dev.kcoap:kcoap-oscore")          // OSCORE
    implementation("dev.kcoap:kcoap-edhoc-oscore")    // EDHOC over CoAP, into OSCORE
}
```

[Getting started](docs/getting-started.md) says which modules each use case needs (client, server, OSCORE,
EDHOC, post-quantum, each transport and each platform), how to add them in a Kotlin Multiplatform or Maven
build, and walks through a first client and server, OSCORE and EDHOC, which
[samples/jvm-consumer](samples/jvm-consumer/README.md) runs as an application of its own. In a Kotlin
Multiplatform project the adapters a target lacks go into the source sets of the targets that have them:
`kcoap-transport-ktor` builds for the JVM, Apple and Linux, and browsers use `kcoap-transport-ktor-websocket`
instead ([platforms](#platforms)).

## Quick start

An OSCORE server and a client that talks to it:

```kotlin
// Resources take OSCORE requests only, unless they say otherwise.
val contexts = InMemoryContextRepository().apply { add(serverContext) }
val server = CoapServer(
    KtorUdpTransport.bind("0.0.0.0", 5683),
    scope,
    CoapServerConfig(security = OscoreServer(contexts)),
) {
    resource("lights") {
        get { CoapResponse.content("on for ${securityIdentity?.description}") }
    }
    resource("status") {
        access = AccessPolicy.Public // for anyone, with or without OSCORE
        get { CoapResponse.content("up") }
    }
}

val client = CoapClient(
    KtorUdpTransport.bind(),
    scope,
    CoapClientConfig { security = OscoreClient(clientContext) },
)
println(client.get("coap://192.0.2.1/lights").payloadAsText())
```

With EDHOC instead of pre-shared OSCORE keys, the client runs the handshake first and its first OSCORE
request carries EDHOC message_3 (RFC 9668), two round trips in all:

```kotlin
val peers = PeerSecurity()
val client = CoapClient(KtorUdpTransport.bind(), scope, CoapClientConfig { security = peers })
val server = CoapUri.parse("coap://192.0.2.1")
val (_, protection) =
    EdhocClientHandshake.over(client, server, initiatorConfig, crypto).runCombined()
peers.install(client, server, protection)
client.get("coap://192.0.2.1/lights")
```

<details>
<summary><strong>How message security fails closed</strong>, and the EDHOC server side</summary>

<br>

Message security fails closed ([ADR 0008](docs/adr/0008-fail-closed-message-security.md)):

- **Server.** Each resource has an `AccessPolicy` (`Public`, `MessageSecurityRequired`, `Authenticated`, or
  your own on the request's identities), inherited down the tree; with `security` set, the default is
  `MessageSecurityRequired`. A refused request gets 4.01 before any handler, block-wise buffer, observation
  or burst, and `/.well-known/core` lists only what the caller may use.
- **Client.** It acts only on responses it verified. An unprotected error, which anyone on the path can
  send, is never repeated with its Echo or continued: the request fails with
  `CoapException(UNVERIFIED_RESPONSE)`, which carries it. A request without a context or installed
  protection fails with `CoapException(SECURITY)` instead of going out in plaintext, unless
  `allowUnprotected` says otherwise.

The EDHOC server mounts `EdhocResource` (public of its own) under `/.well-known` and uses
`CombinedRequestServer` around its `OscoreServer`; the `EdhocServer` behind both adds a context per
handshake to a `MutableSecurityContextRepository`, which a production server bounds. Its handlers and
policies see an `EdhocIdentity` with the client's authenticated credential. See
[kcoap-edhoc-oscore](kcoap-edhoc-oscore/README.md).

</details>

More in the [client and server guide](docs/guide-client-server.md).

## Modules

| Module | What it is |
|---|---|
| [`kcoap-bom`](kcoap-bom/README.md) | The bill of materials: one version for every published module, for Gradle and Maven builds |
| [`kcoap-common`](kcoap-common/README.md) | Logging API and sinks, hex, constant-time helpers, `KcoapException`, the opt-in markers `@InternalKcoapApi` and `@ExperimentalKcoapApi` |
| [`kcoap-crypto`](kcoap-crypto/README.md) | The `CryptoBackend` SPI (all `suspend`, opaque key handles), AES-CCM, HKDF, SHAKE256, KMAC256, SEC1 points, ECDSA DER, X.509 parsing and path validation |
| [`kcoap-crypto-default`](kcoap-crypto-default/README.md) | Backend on cryptography-kotlin: JCA on JVM/Android, CryptoKit and CommonCrypto on Apple, OpenSSL on Linux, WebCrypto in browsers and Node.js |
| [`kcoap-crypto-bc`](kcoap-crypto-bc/README.md) | Backend on Bouncy Castle: ML-KEM and ML-DSA, and the X25519, Ed25519 and ChaCha20/Poly1305 that Android lacks (JVM, Android) |
| [`kcoap-crypto-testsuite`](kcoap-crypto-testsuite/README.md) | Conformance suite for crypto backends, for test source sets: the `supports` contract, NIST's ACVP ML-KEM and ML-DSA vectors, a capability report per target |
| [`kcoap-cbor`](kcoap-cbor/README.md) | Deterministic CBOR and CBOR sequences |
| [`kcoap-cose`](kcoap-cose/README.md) | COSE structures, COSE_Key, CWT Claims Sets |
| [`kcoap-transport`](kcoap-transport/README.md) | Transport interfaces, endpoints, peer identities, URI schemes |
| [`kcoap-transport-ktor`](kcoap-transport-ktor/README.md) | UDP and TCP on ktor-network (JVM, Apple, Linux; not the web), DNS lookup of `coap` host names, and `coaps+tcp` over TLS, client and server, on the JVM |
| [`kcoap-transport-ktor-websocket`](kcoap-transport-ktor-websocket/README.md) | WebSocket client on the ktor client, any engine, browsers included |
| [`kcoap-transport-ktor-websocket-server`](kcoap-transport-ktor-websocket-server/README.md) | WebSocket server on the ktor server, standalone or mounted |
| [`kcoap-testkit`](kcoap-testkit/README.md) | Simulated network with loss, duplication and reordering, and in-memory TCP/WebSocket connections, for tests |
| [`kcoap-coap-message`](kcoap-coap-message/README.md) | CoAP messages, options, URIs, link format, the UDP and RFC 8323 codecs, the message-security SPI; no coroutines |
| [`kcoap-coap`](kcoap-coap/README.md) | The CoAP endpoint, `CoapClient`, `CoapServer`, on `kcoap-coap-message`, which it brings along |
| [`kcoap-oscore`](kcoap-oscore/README.md) | OSCORE; it needs `kcoap-coap-message`, not the endpoint |
| [`kcoap-edhoc`](kcoap-edhoc/README.md) | EDHOC Initiator and Responder |
| [`kcoap-edhoc-oscore`](kcoap-edhoc-oscore/README.md) | EDHOC over CoAP, EDHOC→OSCORE, the combined request |
| [`kcoap-dtls`](kcoap-dtls/README.md) | DTLS interfaces and registries; the engine is implemented last, and the module is not published until then |

Core modules (protocol, wire and SPI code) are common Kotlin only, which the build checks. Every
published module has its public API committed as ABI dumps in `<module>/api`, so API changes are
reviewed as such; declarations marked `@InternalKcoapApi` are plumbing between kcoap's modules, not API
([code style](docs/code-style.md#dependencies-and-api), [versioning](docs/versioning.md)).

## Platforms

Everything is common Kotlin; the platforms differ only in what their cryptography offers, which the
crypto backend reports through capability checks (`crypto.supports(algorithm)`,
`CipherSuite.isSupportedBy(crypto, method)`; [ADR 0001](docs/adr/0001-crypto-capabilities.md)) and fills
with common-code fallbacks where they are small and safe. EDHOC offers and accepts only the suites the
backend runs. Only adapters that wrap a runtime-bound library build for fewer targets.

| Target | Runtime | Crypto under `DefaultCryptoBackend` | Modules | Where CI runs the tests |
|---|---|---|---|---|
| `jvm` | JVM servers, Android 8.0 and later (minSdk 26) | JCA | all | Java 21 on Linux, the interop tests too. Android: below |
| `iosArm64`, `iosSimulatorArm64`, `macosArm64` | Apple | CryptoKit, CommonCrypto | all but `kcoap-crypto-bc` | macOS and the iOS simulator; not on an iPhone |
| `linuxX64` | Linux gateways | OpenSSL 3 | all but `kcoap-crypto-bc` | Linux |
| `js`, `wasmJs` | browsers, Node.js | WebCrypto | all but `kcoap-crypto-bc`, `kcoap-transport-ktor` and `kcoap-transport-ktor-websocket-server` | Node.js. Browsers: below |

Nothing is tested on Windows.

[Platforms](docs/platforms.md) has the minimum versions, the algorithms and EDHOC suites each target runs (from the
conformance suite's capability report), the TLS each runtime has, client and server, and what mobile apps must
handle when they are suspended or change networks.

<details>
<summary><strong>In a browser</strong>: what runs today, how it reaches devices, and what WebCrypto lacks</summary>

<br>

CoAP messages and codecs (UDP and RFC 8323 framing), OSCORE, EDHOC (suites 0–3, 6 and 24) and the
EDHOC→OSCORE glue run in a browser, and so does the client and server stack, over a `DatagramTransport`
the application supplies (as `kcoap-testkit`'s in-memory network does in the tests) and over WebSockets
(RFC 8323) with `kcoap-transport-ktor-websocket`, whose js tests also run in a headless browser against
a JVM listener. CI runs the js and Wasm tests of every module in headless Chrome and Firefox
([testing](docs/testing.md#the-same-tests-on-every-target)). Browsers have no UDP, so reaching a device takes the
WebSocket transport and a proxy such as libcoap's `coap-server`; OSCORE and EDHOC stay end to end across
it. [samples/js-consumer](samples/js-consumer/README.md) is a page that reads a resource with OSCORE over
`coap+ws`, built as a production webpack bundle of about 1.3 MB minified (340 KB with gzip) under a size budget
the build checks, and run in headless Chrome in CI ([platforms](docs/platforms.md#bundle-size)). What WebCrypto
lacks:

- ChaCha20/Poly1305: `UnsupportedAlgorithmException`, so EDHOC suites 4 and 5 are neither offered nor
  accepted there.
- AES-ECB: the AES block under CCM comes from AES-CTR instead, one asynchronous call per block.
- Compressed points: expanded in common code on every platform.
- X25519 and Ed25519 in browsers that predate them, 192-bit AES keys in Chromium:
  `UnsupportedAlgorithmException`; ask `supports(...)` before offering them.

Details in [Architecture: browsers](docs/architecture.md#browsers) and
[kcoap-crypto-default](kcoap-crypto-default/README.md).

</details>

<details>
<summary><strong>On Android</strong>: API level 26 and later, and the checks that hold that line</summary>

<br>

The app uses the `jvm` artifacts, from API level 26 (Android 8.0) on. Checks hold that line:
`checkAndroidApi`, part of `check` and `scripts/test unit`, runs animal-sniffer over every module's jvm
jar against the API 26 signature without the Android SDK, `checkAndroidApiDependencies` does the same for
the libraries behind them and fails on any use not yet triaged, and CI builds
[samples/android-consumer](samples/android-consumer/README.md), an app at minSdk 26 that uses kcoap from
Maven, with R8 on its release builds and lint. Then kcoap's own tests, TLS on the device's Conscrypt included, and
the sample run on emulators at API levels 26, 29, 33 and 36 ([testing](docs/testing.md#on-an-android-device)). Apps need
no R8 rules of their own and no core library desugaring; the sample's README lists what an app needs (Kotlin 2.3 or
newer, Java 17 bytecode) and what the check found in ktor, cryptography-kotlin and Bouncy Castle.

Android's own providers have no Ed25519, and X25519 only on the newest versions, so EDHOC runs suites 2, 3 and 24
there with `DefaultCryptoBackend` (and 5 from Android 10 on), and all of them with [`kcoap-crypto-bc`](kcoap-crypto-bc/README.md) added
([per API level](docs/platforms.md#algorithms-and-edhoc-suites-per-target)).

</details>

## Documentation

The [documentation hub](docs/README.md) lists every guide, design record and reference page. To start:

| Read | For |
|---|---|
| [Getting started](docs/getting-started.md) | which modules to add for each use case, a first client and server, OSCORE, EDHOC, post-quantum |
| [Client and server guide](docs/guide-client-server.md) | serving and requesting resources over UDP, TCP and WebSockets, Q-Block, message security |
| [Platforms](docs/platforms.md) | minimum versions, algorithms and EDHOC suites per target, TLS per runtime, mobile lifecycle |
| [Architecture](docs/architecture.md) | layers, transports, security layering, extension points |
| [RFC compliance](docs/rfc-compliance.md) and [interop](interop/README.md) | what is implemented, section by section, and how it is cross-tested |
| [API reference](https://adihack.github.io/kcoap/) | every public declaration (Dokka), published by each release; `./gradlew dokkaGenerate` builds it into `build/dokka/html` |

## Build and test

Needs a JDK 17 or newer; Gradle downloads everything else, Node.js for the web tests included. Each
test suite is one command:

```bash
scripts/test unit       # unit tests on every target this machine builds, then the build checks
scripts/test interop    # cross-tests with independent peers in both roles; builds Docker images
scripts/test coverage   # unit and interop tests with the coverage reports and the coverage floors
scripts/test apple      # the common tests against CryptoKit and CommonCrypto (macOS only)
scripts/test swift      # the Swift smoke test against the KcoapSmoke framework (macOS only)
scripts/test all        # unit, interop and coverage
```

Extra arguments go to Gradle (`scripts/test interop --tests '*Oscore*'`), and every run ends with a
table of tests per target. CI runs the same suites on Linux and macOS for every push to `main` and every
pull request; a `v*` tag publishes a release ([releasing](docs/releasing.md)). Details, including what
each suite covers, are in [testing](docs/testing.md).

## Project status

The first release, 0.1.0, came out on 2026-11-06. `main` holds what comes next, 0.2.0.

- [Changelog](CHANGELOG.md): what changed, with the security fixes first.
- [Roadmap](docs/roadmap.md): what is done and what comes next. DTLS comes last.
- [Checklist](docs/checklist.md): every requirement with its status, its evidence and what is missing, ending with the
  biggest gaps in order.

## Contributing

Contributions are welcome. kcoap uses the [Developer Certificate of Origin](DCO) instead of a CLA: sign
off every commit with `git commit -s`, which adds a `Signed-off-by` line matching the commit's author,
and a check on every pull request verifies it. Contributions are licensed under Apache-2.0 and you keep
your copyright. [CONTRIBUTING.md](CONTRIBUTING.md) has the workflow, and the
[Code of Conduct](CODE_OF_CONDUCT.md) applies to everyone who takes part. The
[code style](docs/code-style.md) and [testing](docs/testing.md) pages say how the code is written and
tested.

## Security

Do not report vulnerabilities in public issues. [SECURITY.md](SECURITY.md) says how to report them
privately and what to expect.

## Support

Questions, bug reports and feature requests go to [GitHub Issues](https://github.com/adihack/kcoap/issues);
[SUPPORT.md](SUPPORT.md) says what to include and what to expect from a project with one maintainer.

## Sponsors

kcoap has no sponsors yet. Sponsorship through GitHub Sponsors or Open Collective is planned, and
[SPONSORS.md](SPONSORS.md) says what it pays for. Sponsors will be listed in SPONSORS.md, in this
section and at [kcoap.dev/sponsors](https://kcoap.dev/sponsors).

## License

kcoap is licensed under the [Apache License 2.0](LICENSE); see also [NOTICE](NOTICE) and the
[third-party material](docs/third-party.md).

Copyright 2026 Adrian Sołtys and the kcoap contributors.

kcoap™ and kcoap.dev™ are trademarks of Adrian Sołtys. The license grants no permission to use them
beyond describing the origin of the work (Apache-2.0, section 6); [TRADEMARKS.md](TRADEMARKS.md) says
how the names may be used.
