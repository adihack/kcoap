# Getting started

Which kcoap modules a use case needs, how to add them with one version, and a first CoAP client and server,
then OSCORE, EDHOC and post-quantum EDHOC on top. Every Kotlin example on this page is compiled and run, over UDP
on the loopback interface with the platform's cryptography, by
`kcoap-edhoc-oscore/src/jvmTest/kotlin/dev/kcoap/edhoc/oscore/GettingStartedExamplesTest.kt` (on free ports
instead of 5683).

> **Before 1.0, a minor release may break the API.** The latest release is 0.2.0-rc1, the release candidate of 0.2.0. Do
> not use 0.1.0: 0.2.0-rc1 closes more than 40 weaknesses in it. Every breaking change is listed in the
> [changelog](../CHANGELOG.md) with a migration note, and [versioning](versioning.md) says what each kind of release may
> change.

## Add kcoap to a build

0.2.0-rc1 is on [GitHub Packages](https://github.com/adihack/kcoap/packages), under the group `dev.kcoap`. Maven Central
has 0.1.0 only and gets kcoap again with 0.2.0. GitHub asks for a token even for public packages. Make a [personal access
token (classic)](https://github.com/settings/tokens/new?scopes=read:packages&description=kcoap) with nothing but
`read:packages`, and keep it out of your project, in Gradle's own directory:

```properties
# ~/.gradle/gradle.properties
kcoapUsername=<your GitHub name>
kcoapPassword=<the token>
```

In CI, the environment variables `ORG_GRADLE_PROJECT_kcoapUsername` and `ORG_GRADLE_PROJECT_kcoapPassword` do the same.
There is also a way [without a token](#without-a-token).

Import the bill of materials, `kcoap-bom`, and add the modules without versions. kcoap's modules share internal
plumbing, so a build uses one version for all of them, and the BOM sets it for the modules you name and for those they
bring along; a library built on a newer kcoap moves them all to its version together
([kcoap-bom](../kcoap-bom/README.md#version-alignment)):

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
    implementation(platform("dev.kcoap:kcoap-bom:0.2.0-rc1"))
    implementation("dev.kcoap:kcoap-edhoc-oscore")   // EDHOC and OSCORE over CoAP; brings the CoAP stack
    implementation("dev.kcoap:kcoap-crypto-default") // the platform's cryptography
    implementation("dev.kcoap:kcoap-transport-ktor") // UDP and TCP sockets
}
```

In a project from Android Studio, the two repositories go into `settings.gradle.kts` instead, among those of
`dependencyResolutionManagement`.

[samples/jvm-consumer](../samples/jvm-consumer/README.md) is this build as a project of its own, which CI builds
against `publishToMavenLocal` and runs: the examples below, from a first client and server to EDHOC, over UDP on
loopback. [samples/js-consumer](../samples/js-consumer/README.md) is the same for a browser page,
[samples/android-consumer](../samples/android-consumer/README.md) for an Android app, and
[samples/kmp-consumer](../samples/kmp-consumer/README.md) for a multiplatform library.

In a Kotlin Multiplatform project the BOM goes into `commonMain` with the modules every target uses, and an adapter
that some targets lack goes into the source sets of the targets that have it. Targets other than the JVM and Android
need Kotlin 2.5:

```kotlin
// build.gradle.kts of a Kotlin Multiplatform module with jvm, iosArm64 and js targets
kotlin {
    sourceSets {
        commonMain.dependencies {
            implementation(project.dependencies.platform("dev.kcoap:kcoap-bom:0.2.0-rc1"))
            implementation("dev.kcoap:kcoap-edhoc-oscore")
            implementation("dev.kcoap:kcoap-crypto-default")
            implementation("dev.kcoap:kcoap-transport-ktor-websocket") // every target, browsers included
        }
        // Sockets exist on the JVM, Android, Apple and Linux, not in js or wasmJs.
        jvmMain.dependencies { implementation("dev.kcoap:kcoap-transport-ktor") }
        iosMain.dependencies { implementation("dev.kcoap:kcoap-transport-ktor") }
    }
}
```

A Maven build imports the BOM with `<scope>import</scope>` and names the JVM artifacts (`kcoap-coap-jvm`), as the
[kcoap-bom README](../kcoap-bom/README.md#what-it-constrains) shows. It needs the same repository in its POM and the
token in `~/.m2/settings.xml`
([GitHub's guide](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-apache-maven-registry)).

### Without a token

Build the release yourself, into the local Maven repository of your computer. That needs a JDK 17 or newer, and takes a
while the first time, since Gradle downloads the compilers for every platform:

```bash
git clone --depth 1 --branch v0.2.0-rc1 https://github.com/adihack/kcoap.git
cd kcoap
./gradlew publishToMavenLocal -Pkcoap.version=0.2.0-rc1
```

Then this takes the place of the `maven("https://maven.pkg.github.com/…")` block above:

```kotlin
mavenLocal { content { includeGroup("dev.kcoap") } }
```

## Which modules to add

Add the modules of the protocol you use, one crypto backend, and one adapter per transport. The core modules
(kcoap-common, kcoap-crypto, kcoap-cbor, kcoap-cose, kcoap-transport, kcoap-coap-message, kcoap-edhoc) come along
as dependencies of these. Every artifact below is in `kcoap-bom`.

### By protocol

| You want | Add | Notes |
|---|---|---|
| A CoAP client or server | `kcoap-coap` and a transport (below) | `CoapClient`, `CoapServer`, `CoapEndpoint`; Block-wise, Observe, Q-Block (off by default), Echo, access policies. Brings `kcoap-coap-message` |
| OSCORE with pre-shared keys | `kcoap-coap`, `kcoap-oscore`, `kcoap-crypto-default` | `OscoreClient` with `ClientRederivation`, `OscoreServer` with `ServerRederivation`: nothing to store ([below](#oscore-with-pre-shared-keys)). With a peer that lacks Appendix B.2, a durable `SequenceNumberStore` that you supply ([recipes per runtime](../kcoap-oscore/README.md#writing-a-durable-store)) |
| OSCORE without kcoap's stack (a proxy, another CoAP stack) | `kcoap-oscore`, `kcoap-crypto-default` | On `kcoap-coap-message` only; the caller takes over the duties the [kcoap-oscore README](../kcoap-oscore/README.md) lists |
| EDHOC, then OSCORE, over CoAP | `kcoap-edhoc-oscore`, `kcoap-crypto-default` | `EdhocServer`, `EdhocResource`, `EdhocClientHandshake`, `PeerSecurity`; brings `kcoap-edhoc`, `kcoap-oscore` and `kcoap-coap` |
| EDHOC over another carrier | `kcoap-edhoc`, `kcoap-crypto-default` | The sans-IO `EdhocInitiator` and `EdhocResponder`, independent of CoAP |
| Post-quantum EDHOC (suite -24: ML-KEM-512, ML-DSA-44) | add `kcoap-crypto-pq`, or on the JVM and Android `kcoap-crypto-bc` | `PostQuantumCryptoBackend(classical = DefaultCryptoBackend())` runs on every target, `BouncyCastleCryptoBackend` is the better choice where it runs ([which when](../kcoap-crypto-pq/README.md#which-module-when)) |
| Tests without a network | `kcoap-testkit` (test scope) | A lossy in-memory network and in-memory TCP and WebSocket connections on virtual time |
| The private key in a key store (Android KeyStore, PKCS#11, Secure Enclave, WebCrypto) | add `kcoap-crypto-keystore` | `KeyStoreCryptoBackend(DefaultCryptoBackend())` and a class per platform for the key ([README](../kcoap-crypto-keystore/README.md)) |
| A crypto backend of your own | `kcoap-crypto`; `kcoap-crypto-testsuite` (test scope) | The `CryptoBackend` SPI and the conformance suite every backend's tests extend |

### By transport

| Scheme | Module | Client | Server | Runs on |
|---|---|---|---|---|
| `coap` (UDP, RFC 7252) | `kcoap-transport-ktor` | `KtorUdpTransport` | `KtorUdpTransport` | JVM, Android, Apple, Linux |
| `coap+tcp` (RFC 8323) | `kcoap-transport-ktor` | `KtorTcpConnector` | `KtorTcpListener` | JVM, Android, Apple, Linux |
| `coaps+tcp` (TLS) | `kcoap-transport-ktor` | `KtorTlsConnector` | `KtorTlsListener`; on other platforms a TLS-terminating reverse proxy in front of `KtorTcpListener` ([ADR 0010](adr/0010-server-side-tls.md)) | JVM and Android |
| `coap+ws` (RFC 8323) | `kcoap-transport-ktor-websocket`; server: `kcoap-transport-ktor-websocket-server` and a ktor server engine you choose | `KtorWebSocketConnector` | `KtorWebSocketListener` | client everywhere, browsers and Node.js included; server on the JVM, Apple and Linux |
| `coaps+ws` (TLS) | as `coap+ws` | `KtorWebSocketConnector()` on Apple, js and wasmJs; on the JVM and Android, `KtorWebSocketConnector(client)` with an `HttpClient` whose engine checks host names (OkHttp, or the Java engine on the JVM), not CIO ([why](platforms.md#clients)), and with [the limits for that engine](../kcoap-transport-ktor-websocket/README.md#limits-for-a-client-of-your-own) | none in kcoap: a ktor engine that runs TLS (Netty, Jetty) or a TLS-terminating proxy | see [platforms](platforms.md#tls-support-per-runtime) |
| `coaps` (DTLS) | none yet | — | — | DTLS comes last (roadmap E1); a `coaps` request fails with `CoapException(TRANSPORT_UNAVAILABLE)` before anything is sent |
| in memory, for tests | `kcoap-testkit` | `InMemoryNetwork`, `InMemoryConnections` | the same | everywhere |

OSCORE and EDHOC protect requests and responses end to end over every one of these, proxies included, so they are
the way to secure `coap` until DTLS lands. They leave the messaging layer (type, Message ID, token) unprotected,
which DTLS and TLS cover hop by hop ([architecture](architecture.md#layers)).

### By platform

| Platform | Modules | What to know |
|---|---|---|
| **JVM application server** | `kcoap-edhoc-oscore`, `kcoap-crypto-default`, `kcoap-transport-ktor`; `kcoap-transport-ktor-websocket-server` with a ktor engine (`io.ktor:ktor-server-cio` or Netty); `kcoap-crypto-bc` for post-quantum | Java 17 or newer. `coap`, `coap+tcp`, `coaps+tcp` and `coap+ws` servers; `coaps+ws` at a reverse proxy. `InMemoryContextRepository` holds the contexts of an `EdhocServer` within a bound; with pre-shared keys use `ServerRederivation`, or a durable store for the sequence numbers ([which way to take](#which-way-to-take); [sample application](../samples/jvm-consumer/README.md)) |
| **Android app** | `kcoap-edhoc-oscore`, `kcoap-crypto-default`, `kcoap-transport-ktor` and/or `kcoap-transport-ktor-websocket`; `kcoap-crypto-bc` for Ed25519, X25519 and post-quantum | The jvm artifacts, from API level 26; Kotlin 2.4 or newer and Java 17 bytecode in the app; no R8 rules of the app's own ([sample app](../samples/android-consumer/README.md)). **No Android has Ed25519, and X25519 is there for kcoap only on the newest**, so with `DefaultCryptoBackend` EDHOC runs suites 2, 3 and 24 (and 5 from Android 10 on) with P-256 and P-384 credentials. For the Ed25519 and X25519 keys of the examples below, pass `BouncyCastleCryptoBackend(DefaultCryptoBackend())` ([per API level](platforms.md#algorithms-and-edhoc-suites-per-target)) |
| **iPhone or Mac app** (a Kotlin Multiplatform shared module) | `kcoap-edhoc-oscore`, `kcoap-crypto-default`, `kcoap-transport-ktor` and/or `kcoap-transport-ktor-websocket` | CryptoKit and CommonCrypto underneath. The app's one framework `export()`s the kcoap types its Swift code uses; never combine it with a second Kotlin framework. Swift catches kcoap's failures as `NSError` (`@Throws`). The UDP and TCP sockets are BSD sockets; the WebSocket client runs on URLSession. `kcoap-crypto-pq` for post-quantum |
| **Linux gateway** (linuxX64, linuxArm64) | as the JVM server, with `kcoap-crypto-pq` in the place of `kcoap-crypto-bc` | OpenSSL 3, linked into the binary. No TLS in the native socket stack: use a TLS-terminating proxy. For a Raspberry Pi or another ARM board with a 64-bit system, the program is one file, built elsewhere and copied there ([how, and what the board needs](platforms.md#a-device-with-arm-linux)) |
| **Browser** (js, wasmJs) | `kcoap-edhoc-oscore`, `kcoap-crypto-default`, `kcoap-transport-ktor-websocket` | WebCrypto underneath; `coap+ws` and `coaps+ws` (the browser does the TLS) to a proxy that reaches the devices, with OSCORE and EDHOC end to end. A kcoap server accepts a page of another origin only if `allowedOrigins` has it ([web pages](guide-client-server.md#web-pages)). No UDP, TCP or DTLS. No ChaCha20-Poly1305, so EDHOC suites 4 and 5 are never offered there; `kcoap-crypto-pq` adds suite -24. A minimal client with OSCORE bundles to about 1.4 MB minified, 370 KB with gzip ([sample page and its size budget](../samples/js-consumer/README.md); [platforms](platforms.md#bundle-size)) |
| **Node.js** (js, wasmJs) | as the browser | The WebSocket client only: kcoap ships no Node socket transport |

[Platforms](platforms.md) has the minimum versions, the algorithms and EDHOC suites each target runs, the TLS per
runtime and what mobile apps must handle.

## A first client and server

A server on UDP port 5683 with one resource, and a client that asks for it:

```kotlin
suspend fun helloServer(scope: CoroutineScope): CoapServer =
    CoapServer(KtorUdpTransport.bind("0.0.0.0", 5683), scope) {
        resource("hello") { get { CoapResponse.content("Hello") } }
    }

suspend fun helloClient(scope: CoroutineScope) {
    val client = CoapClient(KtorUdpTransport.bind(), scope, CoapClientConfig { requestTimeout = 5.seconds })
    try {
        println(client.get("coap://127.0.0.1:5683/hello").payloadAsText())
    } catch (e: KcoapException) { // here a CoapException, whose reason says what failed
        println("Failed: ${e.message}")
    } finally {
        client.close()
    }
}
```

- The `scope` is yours: the endpoint's coroutines run in it, and cancelling it closes the endpoint. Give it the
  endpoint's lifetime: on Android an `Application`-level scope (or `ProcessLifecycleOwner`'s) for endpoints and
  contexts that outlive a screen, not an Activity's `lifecycleScope`; on a server the application's
  ([mobile lifecycle](platforms.md#mobile-lifecycle)). A scope waits for what runs in it: `main` with `runBlocking { }`
  as the scope does not end before every client and server is closed.
- Error codes come back as responses (`response.isSuccess`). What fails at runtime throws a `CoapException`, with a
  `reason` such as `RESPONSE_TIMEOUT`, `RESET` or `TRANSPORT_UNAVAILABLE`; every protocol's exception extends
  `KcoapException`, so one `catch` covers what their calls report at runtime. The platform's sockets are apart: `bind`
  throws an `IOException` too, such as for a port that is taken. `IllegalArgumentException` and `IllegalStateException`
  mean a mistake in the calling code, such as a string that is not a CoAP URI.
- `CoapClientConfig { ... }` and `CoapEndpointConfig { ... }` are builders: set what you need, the rest keeps its
  default. In the block an option's name means the option, so a value from a property of your class with the same name
  is `this@YourClass.security` ([guide](guide-client-server.md#tuning-the-endpoint)).

The examples on this page leave out the imports. Messages, URIs and responses are in `dev.kcoap.coap`, with clients in
`.client`, servers in `.server` and `CoapException` and `CoapEndpointConfig` in `.stack`. The sockets are in
`dev.kcoap.transport.ktor`, WebSockets in `.websocket` below it, `DefaultCryptoBackend` in `dev.kcoap.crypto.backend`,
and the rest in the package with the name of its module, such as `dev.kcoap.oscore` or `dev.kcoap.edhoc.oscore`.

The [client and server guide](guide-client-server.md) goes on from here: Observe, block-wise bodies, discovery,
TCP and WebSockets, Q-Block, endpoint tuning and tests on virtual time.

## OSCORE with pre-shared keys

Client and server derive their keys from the same Master Secret, each with the other's Sender ID as its Recipient ID
(RFC 8613 §3). Here they agree on fresh keys when they first meet, and again after a restart of either one (Appendix
B.2), so neither stores anything:

```kotlin
val crypto = DefaultCryptoBackend()

suspend fun oscoreServer(scope: CoroutineScope, masterSecret: ByteArray): CoapServer {
    val clients = ServerRederivation(
        listOf( // one entry for each client, with a Master Secret and a Recipient ID of its own
            SecurityContextParameters(
                masterSecret = masterSecret,
                senderId = byteArrayOf(0x01),
                recipientId = byteArrayOf(0x00),
            ),
        ),
        crypto,
    )
    val config = CoapServerConfig(security = OscoreServer(clients))
    return CoapServer(KtorUdpTransport.bind("0.0.0.0", 5683), scope, config) {
        resource("lights") { get { CoapResponse.content("on") } } // OSCORE only: the default with security
        resource("status") {
            access = AccessPolicy.Public // anyone, with or without OSCORE
            get { CoapResponse.content("up") }
        }
    }
}

// Once per process, shared by every client that talks to that server.
fun lightsServer(masterSecret: ByteArray) = ClientRederivation(
    SecurityContextParameters(
        masterSecret = masterSecret,
        senderId = byteArrayOf(0x00),
        recipientId = byteArrayOf(0x01),
    ),
    crypto,
)

suspend fun oscoreClient(scope: CoroutineScope, server: ClientRederivation) {
    val client = CoapClient(KtorUdpTransport.bind(), scope, CoapClientConfig { security = OscoreClient(server) })
    println(client.get("coap://127.0.0.1:5683/lights").payloadAsText())
    client.close()
}
```

- **The Master Secret is 16 random bytes**, from `crypto.randomBytes(16)`, and never a password. Give each client its
  own: whoever has it can pretend to be either side.
- **The first request takes one more round trip**, and so does the next one after a restart of either side. The client
  does that by itself.
- **After a restart of the server, a POST or PATCH may fail once** with `CoapException(UNVERIFIED_RESPONSE)`. The server
  may have run it before it restarted, so the client leaves it to you whether to send it again. The next request works.
- **An observation ends with the old keys, and nobody tells the client.** Over UDP it learns it when it registers again
  after the Max-Age, and `observe` fails. `observeWithRetry`
  [goes on](guide-client-server.md#observing-for-good).
- **With libcoap's server** the first request after a restart of the server fails, whatever its method, and the next one
  brings the new keys ([more](../kcoap-oscore/README.md#keys-that-are-new-after-each-restart)).
- **One object for each server, and one process for each Sender ID.** Two processes that use the same one take the
  context away from each other with every request. How a client chooses among several, also behind a proxy, is in
  [kcoap-oscore](../kcoap-oscore/README.md).
- **What it does not give:** whoever learns the Master Secret later can read everything recorded before, and somebody on
  the path can hold a request back and deliver it late. EDHOC solves the first, and
  [`RequestFreshness`](guide-client-server.md#fresh-requests) the second. Both sides need good random numbers, which the
  platform's cryptography has.
- **It fails closed** ([ADR 0008](adr/0008-fail-closed-message-security.md)). With `security` set, every resource
  takes OSCORE requests only, unless its `AccessPolicy` says otherwise; a plain request gets 4.01 before any handler
  runs. A client without a context for a server sends nothing and fails with `CoapException(SECURITY)`, and it acts
  only on responses it verified.

[ADR 0027](adr/0027-oscore-rederivation.md) has the details.

### Which way to take

| | Take it when | What it costs |
|---|---|---|
| **EDHOC** ([below](#edhoc-then-oscore)) | you can. Each side has a key of its own, and recorded messages stay secret when one leaks later | a credential for each side, and a handshake after a restart of either |
| **A pre-shared key with Appendix B.2** (above) | both sides already share a secret, and both have Appendix B.2: kcoap, or libcoap with `rfc8613_b_2` | a round trip after a restart, two with libcoap's server and its defaults, and 25 bytes in each request |
| **A pre-shared key with a store** (next) | the other side does not have Appendix B.2, or the device has no good random numbers | storage that is durable and never goes back, on every side that restarts |

Never use a pre-shared key with `EphemeralSequenceNumberStore`: after a restart it encrypts other messages with the same
key and nonce, which breaks the encryption.

### With stored sequence numbers

Without Appendix B.2 the keys stay the same, so each side has to remember which sequence numbers it used:

```kotlin
suspend fun serverContexts(masterSecret: ByteArray, store: SequenceNumberStore): InMemoryContextRepository {
    val context = SecurityContext.derive(
        SecurityContextParameters(
            masterSecret = masterSecret,
            senderId = byteArrayOf(0x01),
            recipientId = byteArrayOf(0x00),
        ),
        crypto,
        sequenceStore = store, // durable
    )
    return InMemoryContextRepository().apply { add(context) }
}

// Once per process, shared by every client that talks to that server (below).
suspend fun clientContext(masterSecret: ByteArray, store: SequenceNumberStore): SecurityContext =
    SecurityContext.derive(
        SecurityContextParameters(
            masterSecret = masterSecret,
            senderId = byteArrayOf(0x00),
            recipientId = byteArrayOf(0x01),
        ),
        crypto,
        sequenceStore = store, // durable
    )
```

The server's security is `OscoreServer(serverContexts(masterSecret, store))` then, and the client's
`OscoreClient(clientContext(masterSecret, store))`.

- **The sequence-number store has no default.** A pre-shared Master Secret outlives the process, so its sequence
  numbers must too, or a restarted device reuses nonces (RFC 8613 Appendix B.1.1). Supply a store that is durable
  before `store()` returns; the [kcoap-oscore README](../kcoap-oscore/README.md#writing-a-durable-store) has
  recipes for the JVM and Android, Apple, Linux, browsers and Node.js. A restored context proves its freshness with
  Echo first (Appendix B.1.2), which the client does by itself. `EphemeralSequenceNumberStore` is only for keys that
  are new in this process run, as EDHOC's are.
- **One live context per key.** Derive a pre-shared context once per process and share it, as `clientContext` is
  meant to be used; never derive it twice at the same time from the same store and context name, from two screens
  say. Two live contexts would hand out the same sequence numbers, so one nonce would protect two messages under one
  Sender Key, which RFC 8613 §7.2 forbids. kcoap stops a context that finds another one's value in its store, but
  not two that are derived at the same moment ([kcoap-oscore](../kcoap-oscore/README.md#sequence-numbers-and-freshness)).
  On the server, the one `OscoreServer` holds the context for every request.
- **One store per server that a client talks to.** The store tells contexts apart by their IDs, not by their keys. A
  client that is `0x00` to two servers, both `0x01`, gives each context a store of its own, such as a directory. Do so
  from the start: in an empty store the numbers begin at zero again, which takes
  [new keys](../kcoap-oscore/README.md#sequence-numbers-and-freshness).

## EDHOC, then OSCORE

EDHOC (RFC 9528) authenticates both sides with their credentials and gives them a fresh OSCORE context; with the
combined request of RFC 9668 the whole handshake takes two round trips. Each side has a credential and trusts the
other's. Here it is a raw public key: a CWT Claims Set (CCS) with an Ed25519 key and a name for it:

```kotlin
fun credential(subject: String, kid: Byte, keys: KeyPair): LocalCredential {
    val key = CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, keys.publicKey, kid = byteArrayOf(kid))
    return LocalCredential(
        AuthenticationCredential.ccs(CwtClaimsSet(subject, key)),
        CredentialIdentifier.KeyId(byteArrayOf(kid)),
        keys.privateKey,
        AuthenticationKind.SIGNATURE,
    )
}

fun initiatorConfig(client: LocalCredential, server: LocalCredential) = EdhocInitiatorConfig(
    method = EdhocMethod.SIGNATURE_SIGNATURE,
    cipherSuites = listOf(CipherSuite.SUITE_0),
    credentials = listOf(client),
    credentialResolver = TrustedCredentials(crypto, listOf(server.credential)),
)

fun responderConfig(server: LocalCredential, client: LocalCredential) = EdhocResponderConfig(
    methods = setOf(EdhocMethod.SIGNATURE_SIGNATURE),
    cipherSuites = listOf(CipherSuite.SUITE_0),
    credentials = listOf(server),
    credentialResolver = TrustedCredentials(crypto, listOf(client.credential)),
)
```

`keys` comes from `crypto.generateKeyPair(KeyType.ED25519)`. A real client and server make their keys once and keep
them, on the JVM for example so:

```kotlin
/** The key pair in [file], made when there is none. Whoever reads the file can pretend to be this side. */
suspend fun storedKeys(file: Path): KeyPair {
    if (!Files.exists(file)) {
        val made = crypto.generateKeyPair(KeyType.ED25519)
        val both = (made.privateKey as SoftwarePrivateKey).encoded() + made.publicKey // 32 bytes each
        val ownerOnly = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
        val isPosix = "posix" in file.fileSystem.supportedFileAttributeViews() // not on Windows
        Files.write(if (isPosix) Files.createFile(file, ownerOnly) else Files.createFile(file), both)
    }
    val stored = Files.readAllBytes(file)
    return crypto.importKeyPair(KeyType.ED25519, stored.copyOfRange(0, 32), stored.copyOfRange(32, 64))
}
```

Windows has no such permissions: keep the file in a folder that only the user can open, such as their own.

The other side never sees that file. Give it the bytes of `credential("client", 0x0c, keys).credential.encoded`, which
hold only the public key, and let it read them with `AuthenticationCredential.ccs(bytes)` for its `TrustedCredentials`.

The server mounts the EDHOC resource and verifies OSCORE, the combined request included, against the contexts
EDHOC adds; the client runs the handshake and installs the protection it returns:

```kotlin
suspend fun edhocServer(scope: CoroutineScope, config: EdhocResponderConfig): CoapServer {
    val contexts = InMemoryContextRepository() // one context per handshake, 20 000 at most
    val edhoc = EdhocServer(config, crypto, contexts)
    val security = CombinedRequestServer(edhoc, OscoreServer(contexts))
    return CoapServer(KtorUdpTransport.bind("0.0.0.0", 5683), scope, CoapServerConfig(security = security)) {
        resource(".well-known") { add(EdhocResource(edhoc)) } // POST /.well-known/edhoc, public
        resource("lights") {
            get {
                val peer = (securityIdentity as EdhocIdentity).peerCredential // who EDHOC authenticated
                CoapResponse.content("on for ${peer.claimsSet?.subject}")
            }
        }
    }
}

suspend fun edhocClient(scope: CoroutineScope, config: EdhocInitiatorConfig) {
    val peers = PeerSecurity()
    val client = CoapClient(KtorUdpTransport.bind(), scope, CoapClientConfig { security = peers })
    val server = CoapUri.parse("coap://127.0.0.1:5683")
    // message_1 and message_2 here; message_3 rides on the first OSCORE request (RFC 9668).
    val (_, protection) = EdhocClientHandshake.over(client, server, config, crypto).runCombined()
    peers.install(client, server, protection)
    println(client.get("coap://127.0.0.1:5683/lights").payloadAsText())
    client.close()
}
```

- EDHOC offers and accepts only the cipher suites the backend runs (`CipherSuite.isSupportedBy(crypto, method)`), so
  a list that names suites a platform lacks still works there. Suites 2 and 3 (P-256) are the ones RFC 9528 makes
  mandatory; suite 0 (X25519, Ed25519) is used here because its credentials are short.
- The example pins the peer's credential (`TrustedCredentials`). To trust whatever certificate an authority issued,
  give it an `X509PathValidator` with that authority's certificate and the name you expect. It does not check
  revocation ([kcoap-edhoc](../kcoap-edhoc/README.md#certificates-trust-and-authorization)). `TrustedIssuers` does the
  same for CBOR Web Tokens, which are smaller ([tokens](../kcoap-edhoc/README.md#tokens-an-issuer-instead-of-a-list)).
- A production `EdhocServer` bounds its repository and its pending handshakes; the
  [kcoap-edhoc-oscore README](../kcoap-edhoc-oscore/README.md) says how, and what a handler learns about its peer.
- `runCombined()` and `run()` return the EDHOC session too, for the peer's credential
  (`session.edhoc.peerCredential`). Its secrets are wiped, since the
  OSCORE keys can be derived again from them (RFC 9528 §9.8). For more keys from its exporter, pass
  `keepsSessionKeys = true` to the handshake and destroy the session yourself.
- Each side names the session with a connection identifier, which every OSCORE request to it carries afterwards. By
  default it is one random byte, as short as possible, which EDHOC sends as an integer from -24 to 23 (RFC 9528
  §3.3.2). For a peer that does not get along with these, or a device
  [behind a proxy](operating.md#a-coap-proxy-for-devices), choose longer ones in `EdhocInitiatorConfig` or
  `EdhocResponderConfig`:
  `connectionIdentifiers = ConnectionIdentifierProvider { crypto, _ -> ConnectionIdentifier(crypto.randomBytes(6)) }`.
- A handshake fails with an `EdhocException`, also a `KcoapException`: `EdhocPeerErrorException` when the server
  sent an EDHOC error (with the suite to retry with, if that was the problem), `EdhocTransferException` when it did
  not answer with EDHOC at all. With `isTransient` the server was busy, or a proxy did not reach it: try again later.
- After `runCombined()` the server has not seen the client's credential yet: message_3 brings it with the first request.
  A client that the server refuses therefore fails there, with `CoapException(UNVERIFIED_RESPONSE)`. The EDHOC error is
  the body of `exception.response`, with Content-Format `EDHOC_CBOR_SEQ` (`EdhocError.decode`), and nothing has verified
  it. Running EDHOC again does not help before the server knows the credential.

## Post-quantum EDHOC

With a backend that adds ML-KEM and ML-DSA to the platform's classical cryptography, EDHOC also runs suite -24
(ML-KEM-512, ML-DSA-44; libedhoc's private suite of draft-ietf-lake-pqsuites). There are two, and an application takes
one of them:

```kotlin
// Every target: ML-KEM and ML-DSA in common Kotlin, everything else from the platform.
val postQuantum = PostQuantumCryptoBackend(classical = DefaultCryptoBackend())

// JVM and Android: the same algorithms from Bouncy Castle, which is faster.
val postQuantumOnTheJvm = BouncyCastleCryptoBackend(classical = DefaultCryptoBackend())
```

The first is `kcoap-crypto-pq`, kcoap's own code, which nobody outside the project has audited
([what it cannot promise](../kcoap-crypto-pq/README.md#side-channels)). The second is `kcoap-crypto-bc`, which on
Android also adds the X25519, Ed25519 and ChaCha20/Poly1305 that the platform lacks.

Pass `postQuantum` wherever `crypto` goes above, list `CipherSuite.SUITE_PQC_1` in the configurations, and give each
side an ML-DSA-44 credential (a `CoseKey` of type `AKP` with `SignatureAlgorithm.ML_DSA_44`). Its message_2 and
message_3 exceed a UDP datagram and travel block-wise. So message_3 never fits a combined request:
`runCombined()` finds that out at the first request and sends message_3 alone ahead of it (RFC 9668 §3.2.2 step
3.1). The client here takes `run()`, which does the same before it returns, and installs the context:

```kotlin
val session = EdhocClientHandshake.over(client, server, config, postQuantum).run() // message_1 to message_3
peers.install(client, server, OscoreClient(session.oscore))
```

Suite -24 is cross-tested against libedhoc in both roles with EDHOC's own messages
([kcoap-edhoc](../kcoap-edhoc/README.md)); over kcoap's CoAP stack it runs this way between kcoap's client and
server (message_2 in Block2, message_3 in Block1), not yet against another CoAP implementation. With a backend that
lacks ML-KEM or ML-DSA, EDHOC leaves suite -24 out by itself.

## Over TCP, TLS and WebSockets

The URI scheme picks the transport, so the code above works over any of them once the endpoint has a connector or
listener for the scheme:

```kotlin
fun reliableClient(scope: CoroutineScope): CoapClient =
    CoapClient(listOf(KtorTcpConnector(), KtorTlsConnector(), KtorWebSocketConnector()), scope)
```

That client sends `coap+tcp`, `coaps+tcp` (the TLS connector, on the JVM and Android) and `coap+ws` requests, and
`coaps+ws` where the WebSocket connector's own engine authenticates the server: on Apple, in browsers and on
Node.js. On the JVM and Android, give the connector an `HttpClient` whose engine checks host names, such as OkHttp
or (on the JVM) the Java engine, for `coaps+ws`; not CIO, whose name check falls short of RFC 9525 §6
([platforms](platforms.md#clients)). ktor sets no limit on what a server can make such a client queue, and the engines
take different ones; this is the one for OkHttp ([the others](../kcoap-transport-ktor-websocket/README.md#limits-for-a-client-of-your-own)):

```kotlin
val http = HttpClient(OkHttp) {
    install(WebSockets) {
        channels { incoming = bounded(512, ChannelOverflow.CLOSE); outgoing = bounded(8) }
    }
}
val client = CoapClient(listOf(KtorWebSocketConnector(http)), scope)
```

A request whose scheme the endpoint cannot serve, `coaps` included, fails with `CoapException(TRANSPORT_UNAVAILABLE)`
before anything is sent. Servers over TCP and WebSockets are in the
[guide](guide-client-server.md#over-tcp-and-websockets); `coaps+tcp` servers have `KtorTlsListener` on the JVM and a
reverse proxy elsewhere ([platforms](platforms.md#servers)).

## Next steps

- [Client and server guide](guide-client-server.md): Observe, block-wise, Q-Block, discovery, message security,
  tuning, tests without a network.
- [Platforms](platforms.md): minimum versions, the capability matrix, TLS per runtime, mobile lifecycle.
- [Logging](logging.md): levels per tag, sinks, a ring buffer for diagnostics.
- The module READMEs, from the [documentation hub](README.md#reference), and the
  [API reference](https://adihack.github.io/kcoap/), which each release publishes (`./gradlew dokkaGenerate` builds
  it into `build/dokka/html`).
