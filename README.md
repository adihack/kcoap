<div align="center">

<img src="docs/assets/kcoap-logo.svg" alt="kcoap logo" width="112" height="112">

<h1>kcoap</h1>

<p><strong>CoAP, OSCORE and EDHOC for Kotlin Multiplatform</strong></p>

<p>
  <a href="https://github.com/adihack/kcoap/actions/workflows/ci.yml"><img src="https://github.com/adihack/kcoap/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <a href="https://kotlinlang.org"><img src="https://img.shields.io/badge/Kotlin-2.5.0-7F52FF?logo=kotlin&amp;logoColor=white" alt="Kotlin 2.5.0"></a>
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

kcoap™ is a Kotlin Multiplatform library for CoAP (RFC 7252), the web protocol for small devices and weak networks. It
works like HTTP, with requests, responses and URIs, but in small messages over UDP, and a client can ask to be told when
a resource changes. OSCORE (RFC 8613) encrypts the messages end to end, also through proxies, and EDHOC (RFC 9528)
agrees on the keys for that. kcoap has all three, for clients and servers.

> **The latest release is 0.2.0-rc2**, a release candidate of 0.2.0. Try it in your application and
> [tell what you find](https://github.com/adihack/kcoap/issues/new/choose). **Do not use 0.1.0**, the version on Maven
> Central: 0.2.0-rc2 closes more than 40 weaknesses in it ([changelog](CHANGELOG.md)).

## What works and what does not

Clients and servers run on the JVM, Android, iOS, macOS and Linux, over UDP, TCP and WebSockets. Browsers and Node.js
have a client over WebSockets and reach devices through a proxy. Know this before you build on it:

- **Nobody outside the project has audited kcoap.** It has one maintainer.
- **The API may still change.** Until 1.0, a minor release may break it, with a migration note in the changelog
  ([versioning](docs/versioning.md)).
- **There is no DTLS, so no `coaps://`.** Over UDP, OSCORE protects the messages.
- **OSCORE with pre-shared keys has no forward secrecy**: whoever learns the key can read what was recorded before.
  EDHOC has it. With a peer that lacks Appendix B.2 of OSCORE you also need a store for the sequence numbers
  ([which way to take](docs/getting-started.md#which-way-to-take)): whoever starts from zero again with the same keys
  breaks the encryption.
- **TLS depends on the platform.** `coaps+tcp` has a client and a server on the JVM and Android, with certificates only,
  and neither on Apple and Linux native. `coaps+ws` has a client, on Apple and the web by default and elsewhere with an
  `HttpClient` of yours that checks the server's name; a server needs something in front that ends TLS
  ([TLS per runtime](docs/platforms.md#tls-support-per-runtime)).
- **Certificates** can be pinned or validated up to an authority of yours in EDHOC, and CBOR Web Tokens likewise.
  [Revocation is not checked](kcoap-crypto/README.md#certificates), and RSA is not supported there.
- **Bodies are held in memory as a whole**, up to 1 MiB unless you allow more. For larger files there are functions that
  send and take them [in pieces](docs/guide-client-server.md#large-files).
- **Missing from the RFCs:** multicast and HTTP proxies in CoAP, OSCORE over HTTP, and the reverse message flow in EDHOC.
  The [table below](#protocol-support) and the [checklist](docs/checklist.md) have the rest.

## Installation

0.2.0-rc2 is on GitHub Packages, which asks for a token even for public packages:
[make one](https://github.com/settings/tokens/new?scopes=read:packages&description=kcoap) that can only read packages, and
put `kcoapUsername=<your GitHub name>` and `kcoapPassword=<the token>` into `~/.gradle/gradle.properties`. Maven Central
gets kcoap again with 0.2.0. The bill of materials, `kcoap-bom`, gives every kcoap module the same version:

```kotlin
// build.gradle.kts of a JVM or Android project
repositories {
    mavenCentral() // what kcoap builds on
    maven("https://maven.pkg.github.com/adihack/kcoap") {
        name = "kcoap" // so Gradle takes kcoapUsername and kcoapPassword
        credentials(PasswordCredentials::class)
        content { includeGroup("dev.kcoap") }
    }
}

dependencies {
    implementation(platform("dev.kcoap:kcoap-bom:0.2.0-rc2"))
    implementation("dev.kcoap:kcoap-edhoc-oscore")   // EDHOC and OSCORE over CoAP; brings the CoAP stack
    implementation("dev.kcoap:kcoap-crypto-default") // the platform's cryptography
    implementation("dev.kcoap:kcoap-transport-ktor") // UDP and TCP sockets
}
```

This needs Java 17 or Android 8.0 (API level 26) or newer, and Kotlin 2.4, or 2.5 in a project that also builds for
other platforms. For plain CoAP, `kcoap-coap` and `kcoap-transport-ktor` are enough. [Getting
started](docs/getting-started.md#add-kcoap-to-a-build) has the modules for each use case and platform, with Kotlin
Multiplatform, Android and Maven builds, and the way without a token.

## Quick start

A server with one resource, and a client that reads it, as a whole program:

```kotlin
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.transport.ktor.KtorUdpTransport
import kotlinx.coroutines.runBlocking

fun main() = runBlocking {
    val server = CoapServer(KtorUdpTransport.bind("127.0.0.1", 5683), scope = this) {
        resource("hello") { get { CoapResponse.content("Hello") } }
    }

    val client = CoapClient(KtorUdpTransport.bind(), scope = this)
    println(client.get("coap://127.0.0.1/hello").payloadAsText())

    client.close() // both live as long as their scope, so without this `main` would never end
    server.close()
}
```

That is not protected. With OSCORE, both sides share a key, and derive new ones from it after each restart, so that they
have nothing to store ([how](docs/getting-started.md#oscore-with-pre-shared-keys)):

```kotlin
val clients = ServerRederivation(listOf(serverParameters), crypto) // the key and the IDs of each client
val server = CoapServer(
    KtorUdpTransport.bind("0.0.0.0", 5683),
    scope,
    CoapServerConfig(security = OscoreServer(clients)),
) {
    resource("lights") { // OSCORE requests only, the default with `security`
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
    CoapClientConfig { security = OscoreClient(ClientRederivation(clientParameters, crypto)) },
)
println(client.get("coap://192.0.2.1/lights").payloadAsText())
```

With EDHOC there is no shared key. Each side has a credential, such as a certificate or a public key, and the client
runs a handshake first ([both sides](docs/getting-started.md#edhoc-then-oscore)):

```kotlin
val peers = PeerSecurity()
val client = CoapClient(KtorUdpTransport.bind(), scope, CoapClientConfig { security = peers })
val server = CoapUri.parse("coap://192.0.2.1")
val (_, protection) =
    EdhocClientHandshake.over(client, server, initiatorConfig, crypto).runCombined()
peers.install(client, server, protection)
client.get("coap://192.0.2.1/lights")
```

Once `security` is set, it fails closed ([ADR 0008](docs/adr/0008-fail-closed-message-security.md)). The server answers
unprotected requests with 4.01 before a handler sees them, except for resources that say otherwise. The client acts only
on responses that it verified, and sends nothing but the EDHOC handshake in clear, unless `allowUnprotected` permits it.

The [client and server guide](docs/guide-client-server.md) goes on from here, and [running a server](docs/operating.md)
is for who operates one.

## Protocol support

States follow the [checklist](docs/checklist.md), which names every open item and its next step;
[RFC compliance](docs/rfc-compliance.md) has the detail section by section.

| Protocol | RFC | State | Verified by |
|---|---|---|---|
| CoAP over UDP: messaging, client and server, options, URIs, conditional requests | 7252 | partial: multicast (§8) to do, and a cache in the forward proxy (§5.7); DTLS (§9) last | per-section unit tests and end-to-end runs on a simulated lossy network; libcoap both directions |
| Link format, `/.well-known/core` | 6690 | done | RFC 6690 §5 examples; libcoap discovery both directions |
| Observe | 7641 | partial: a client registers again when Max-Age ends (§3.3.1), but not with Q-Block; a retransmitted notification keeps its Observe value (§4.4) | `ObserveTest`, `RenewedObservationTest`, `RevocationTest`, `ObservationContextTest`; libcoap over UDP, TCP and WebSockets |
| Block-wise transfers | 7959 | partial: a notification does not keep to the block size that a proxy asked for under OSCORE | `BlockwiseTest`, `BlockwiseConformanceTest`; libcoap both directions |
| Q-Block | 9177 | done, off by default; §4.8 (multicast) and §8–9 (caching and HTTP proxies) not applicable | every figure of §10 and Appendices A–B on virtual time; soaks at 10 % and 30 % loss; libcoap 4.3.5b both directions over UDP, TCP and WebSockets |
| FETCH, PATCH, iPATCH | 8132 | done | `BodyFormatTest`, `FetchBodyTest`, `RequestResponseTest`, `ObserveTest`; libcoap both directions |
| No-Response | 7967 | done | `NoResponseTest`, `RequestResponseTest`, `EdgeCaseTest`; libcoap as the server |
| Echo, Request-Tag | 9175 | done: address verification against amplification, opt-in for single responses; resources that ask for fresh requests (§2.3) | `MessageSecurityTest`, `BlockwiseTest`, `AmplificationTest`, `RequestFreshnessTest`, `EchoReuseTest`; libcoap |
| Hop-Limit | 8768 | done, in the forward proxy | `ProxyHopLimitTest`; libcoap's client against the proxy |
| CoAP over TCP and WebSockets: CSM, Ping/Pong, Release, Abort, BERT, Observe | 8323 | partial: `coaps+tcp` on the JVM and Android only, client and server, with certificates; `coaps+ws` as a client only, on the ktor engine's TLS where it authenticates the server (by default Apple and browsers; on the JVM with an application's `HttpClient`); both cross-tested ([platforms](docs/platforms.md#tls-support-per-runtime)) | RFC 8323 figures byte for byte; in-memory and loopback tests; libcoap both directions over TCP and WebSockets |
| OSCORE | 8613 | partial: HTTP to do; signaling over TCP stays unprotected ([ADR 0027](docs/adr/0027-oscore-rederivation.md)) | every Appendix C vector byte for byte; libcoap both directions, raw and through the stack, Appendix B.2 included |
| EDHOC: methods 0–3, suites 0–6 and 24 | 9528 | partial: suite 25 and C509 credentials to do | both RFC 9529 traces byte for byte, all §4 invalid messages; libedhoc and Californium both roles |
| Post-quantum EDHOC: KEM-based key exchange (private suite -24) | draft-ietf-lake-pqsuites §3 | done | handshakes with real ML-KEM and ML-DSA in the common tests; libedhoc (liboqs) both roles, from the JVM |
| EDHOC over CoAP, EDHOC→OSCORE, combined request | 9528 App. A, 9668 | partial: forward flow and combined request work end to end, also through a proxy that fragments them; reverse flow (App. A.2.2) to do | RFC 9668 Figure 4 byte for byte; full-stack tests; aiocoap and Californium both roles |
| ML-KEM, ML-DSA | FIPS 203, 204 | done: kcoap's own code on every platform, which nobody outside has audited, and Bouncy Castle's on the JVM and Android | vectors of NIST and Wycheproof; the two against each other |
| DTLS 1.2 | 6347, 7925, 9146 | interfaces only; the engine comes last | — |

## How it is tested

- **The RFCs' own vectors, byte for byte:** every OSCORE vector of RFC 8613 Appendix C, both EDHOC traces of RFC 9529 in
  both roles and all of its invalid messages, the combined request of RFC 9668, and the example messages of RFC 7252,
  7641, 7959 and 8323.
- **Other implementations, in both roles, in CI:** libcoap for CoAP, OSCORE and Q-Block, libedhoc for EDHOC, aiocoap and
  Eclipse Californium for EDHOC over CoAP ([interop](interop/README.md)).
- **On every platform:** the same common tests run where the table below says.
- **Hostile input:** fuzzers for the decoders and for running clients and servers, cases of Project Wycheproof for the
  cryptography, and networks that lose, repeat and reorder messages.

[Testing](docs/testing.md) has the details.

## Platforms

All protocol code is common Kotlin. The platforms differ in what their cryptography offers, and EDHOC offers and accepts
only the cipher suites that run there.

| Target | Runs on | Cryptography | Modules | Where CI runs the tests |
|---|---|---|---|---|
| `jvm` | Java 17 or newer | JCA | all | Java 21 on Linux and Windows |
| `jvm` | Android 8.0 (API level 26) or newer | the system's JCA providers | all | emulators at API levels 26, 29, 33 and 36; not on a phone |
| `iosArm64`, `iosSimulatorArm64`, `macosArm64` | iOS and macOS | CryptoKit, CommonCrypto | all but `kcoap-crypto-bc` | macOS and the iOS simulator; not on an iPhone |
| `linuxX64`, `linuxArm64` | Linux on x64 and on 64-bit ARM, such as a Raspberry Pi with a 64-bit system | OpenSSL 3, linked in | all but `kcoap-crypto-bc` | Linux, on x64 and on an ARM server; not on a Raspberry Pi |
| `js`, `wasmJs` | browsers, Node.js | WebCrypto | all but `kcoap-crypto-bc`, `kcoap-transport-ktor` and `kcoap-transport-ktor-websocket-server` | Node.js, headless Chrome and Firefox, Safari on macOS; not on an iPhone |

- **Android** has no Ed25519, and X25519 only on the newest versions. EDHOC runs suites 2, 3 and 24 there,
  5 from Android 10 on, and the others with [`kcoap-crypto-bc`](kcoap-crypto-bc/README.md) added. An app needs no R8
  rules of its own ([sample](samples/android-consumer/README.md)).
- **Browsers** have no UDP, so a page reaches devices through a proxy, a [kcoap
  server](docs/guide-client-server.md#a-proxy-for-other-servers) or, for devices on the proxy's own port, libcoap's
  `coap-server`, with OSCORE and EDHOC end to end ([how](docs/architecture.md#browsers),
  [sample](samples/js-consumer/README.md)). WebCrypto has no ChaCha20/Poly1305, so EDHOC suites 4 and 5 do not run
  there.
- **Post-quantum EDHOC** runs everywhere with [`kcoap-crypto-pq`](kcoap-crypto-pq/README.md) added, and on the JVM and
  Android faster with `kcoap-crypto-bc`.
- **Windows** runs the `jvm` artifacts. There are no native ones for it.

[Platforms](docs/platforms.md) has the minimum versions, the algorithms per platform, and what a mobile app must handle
when it is suspended or changes networks.

## Modules

The modules that an application adds:

| Module | What it is |
|---|---|
| [`kcoap-bom`](kcoap-bom/README.md) | One version for every module, for Gradle and Maven builds |
| [`kcoap-coap`](kcoap-coap/README.md) | `CoapClient` and `CoapServer` |
| [`kcoap-oscore`](kcoap-oscore/README.md) | OSCORE; also usable with another CoAP stack |
| [`kcoap-edhoc-oscore`](kcoap-edhoc-oscore/README.md) | EDHOC over CoAP, then OSCORE; brings the two above |
| [`kcoap-crypto-default`](kcoap-crypto-default/README.md) | The platform's cryptography, through cryptography-kotlin |
| [`kcoap-crypto-bc`](kcoap-crypto-bc/README.md) | Bouncy Castle for the JVM and Android: ML-KEM, ML-DSA, and what Android lacks |
| [`kcoap-crypto-pq`](kcoap-crypto-pq/README.md) | ML-KEM and ML-DSA for every platform, in common Kotlin |
| [`kcoap-crypto-keystore`](kcoap-crypto-keystore/README.md) | Private keys that stay in a key store: Android KeyStore, PKCS#11, Secure Enclave, WebCrypto |
| [`kcoap-transport-ktor`](kcoap-transport-ktor/README.md) | UDP and TCP, and on the JVM and Android `coaps+tcp` |
| [`kcoap-transport-ktor-websocket`](kcoap-transport-ktor-websocket/README.md) | The WebSocket client, browsers included |
| [`kcoap-transport-ktor-websocket-server`](kcoap-transport-ktor-websocket-server/README.md) | The WebSocket server, standalone or in a ktor application |
| [`kcoap-testkit`](kcoap-testkit/README.md) | A simulated network that loses, repeats and reorders messages, for your tests |

These bring the rest along: [`kcoap-common`](kcoap-common/README.md), [`kcoap-cbor`](kcoap-cbor/README.md),
[`kcoap-cose`](kcoap-cose/README.md), [`kcoap-crypto`](kcoap-crypto/README.md) (the `CryptoBackend` interface, X.509),
[`kcoap-transport`](kcoap-transport/README.md), [`kcoap-coap-message`](kcoap-coap-message/README.md) (messages and
codecs without the stack) and [`kcoap-edhoc`](kcoap-edhoc/README.md) (EDHOC without CoAP).
[`kcoap-crypto-testsuite`](kcoap-crypto-testsuite/README.md) tests a crypto backend of your own.
[`kcoap-dtls`](kcoap-dtls/README.md) has only interfaces so far and is not published.

## Documentation

The [documentation hub](docs/README.md) lists every page. To start:

| Read | For |
|---|---|
| [Getting started](docs/getting-started.md) | which modules to add, a first client and server, OSCORE, EDHOC, post-quantum |
| [Client and server guide](docs/guide-client-server.md) | serving and requesting resources, Observe, TCP and WebSockets, caching, message security |
| [Running a server](docs/operating.md) | limits, logs, metrics, restarts, proxies and keys |
| [Architecture](docs/architecture.md) | layers, transports, security, what you can replace |
| [RFC compliance](docs/rfc-compliance.md) | what is implemented, section by section |
| [API reference](https://adihack.github.io/kcoap/) | every public declaration, published by each release |
| [Changelog](CHANGELOG.md) and [roadmap](docs/roadmap.md) | what changed, and what comes next |

## Build and test

You need a JDK 17 or newer; Gradle downloads everything else for the unit tests.

```bash
scripts/test unit       # unit tests on every target this machine builds, then the build checks
scripts/test interop    # tests against the other implementations; needs Docker
```

[Testing](docs/testing.md) has the other suites (coverage, Apple, Android, browsers) and what CI runs.

## Contributing, security and support

- [CONTRIBUTING.md](CONTRIBUTING.md) has the workflow. Sign off every commit with `git commit -s`
  ([Developer Certificate of Origin](DCO)); there is no CLA, and you keep your copyright. The
  [Code of Conduct](CODE_OF_CONDUCT.md) applies to everyone who takes part.
- **Do not report vulnerabilities in public issues.** [SECURITY.md](SECURITY.md) says how to report them privately.
- Questions, bug reports and feature requests go to [GitHub Issues](https://github.com/adihack/kcoap/issues)
  ([SUPPORT.md](SUPPORT.md)).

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
