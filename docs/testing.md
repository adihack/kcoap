# Testing

kcoap is tested at three levels, from the most precise to the most realistic.

## 1. RFC test vectors, byte for byte

Every protocol module checks the examples its RFCs publish, value by value. A test fails on the
first byte that differs, which pins down the exact step that is wrong.

| Module | Vectors |
|---|---|
| `kcoap-crypto` | FIPS 202 (SHAKE256) and NIST CAVP's vectors of SHAKE256, SHAKE128, SHA3-256 and SHA3-512 around the bounds of their blocks, NIST SP 800-185 (the three KMAC256 samples) |
| `kcoap-crypto-default` | FIPS 197 (the AES block, through ECB and CTR), RFC 3610 (AES-CCM, all 24), RFC 5869 (HKDF), Project Wycheproof (HKDF with SHA-384), RFC 7748 (X25519 and X448: §5.2 with 1,000 iterations, §6), RFC 8032 §7.1 (Ed25519, all five), RFC 8613 Appendix C (AEAD and key derivation), SEC 2 base points (point decompression) |
| `kcoap-crypto-testsuite` | NIST ACVP ML-KEM and ML-DSA key generation, encapsulation, decapsulation, signing and verification, and one published known answer per classical algorithm (RFC 3610 and the cose-wg examples for AES-CCM, the GCM test cases, RFC 8439, RFC 7748 §6.1 and §6.2, RFC 5903 §8.1 and §8.2, RFC 8032, RFC 6979 §A.2.5 and §A.2.6, FIPS 180-4, FIPS 202, RFC 4231), and a selection of Project Wycheproof, run through each backend that extends its suites |
| `kcoap-crypto-bc` | The ACVP suites of `kcoap-crypto-testsuite`, through the public backend |
| `kcoap-crypto-pq` | The same suites on every target; digests over many operations that others published ([CCTV](https://github.com/C2SP/CCTV) for ML-DSA, Go's `crypto/mlkem` for ML-KEM-768; Bouncy Castle's for the other two sets of ML-KEM): 100 of each set on every target, 10,000 of ML-KEM-768 and ML-DSA-44 on the JVM, and of ML-DSA-65 and 87 every night |
| `kcoap-cbor` | RFC 8949 Appendix A and F |
| `kcoap-cose` | RFC 9052 Appendix C and the other examples of the COSE Working Group, for one signer or recipient (70 messages); RFC 8392 Appendix A (every token); RFC 9964 Appendix A.2 (ML-DSA); RFC 8613 C.4 (AAD), RFC 9529 credentials |
| `kcoap-coap-message` | the example messages of RFC 7252 Appendix A, RFC 7641 Appendix A, RFC 7959 §3.4 and RFC 8323 (73 messages, written and read), the URIs of RFC 7252 Appendix B, RFC 8613 Appendix C messages (codec) |
| `kcoap-coap` | the message flows of RFC 7959 §3.1 to §3.3, message by message with their block options; RFC 9177 §10 and Appendices A and B (Q-Block) |
| `kcoap-oscore` | RFC 8613 Appendix C.1–C.8, every intermediate value, both sides |
| `kcoap-edhoc` | RFC 9529 traces |

Scripts in `tools/` extract the vectors from the RFC text, NIST's files, Wycheproof's and those of the COSE Working
Group; they are not typed in by hand. `tools/check-vectors.sh` runs them all in a copy and fails when a committed file under a `vectors/` directory
differs from what they write or comes from none of them. CI runs it when the vectors or the scripts change, and once a
week (`vectors.yml`).

Every crypto backend also runs the conformance suite of `kcoap-crypto-testsuite`: its `supports` answers must
hold (what it says it runs works and reproduces the known answers, what it says it lacks throws
`UnsupportedAlgorithmException`), on every target it builds for. The suite prints a capability report, which
the build copies into its log: `[jsNodeTest] kcoap-crypto capabilities of DefaultCryptoBackend: AEAD yes ...`.
A second suite of that module, `HostileInputConformanceTest`, replays cases of Project Wycheproof and tries message
lengths on a boundary, unusable peer keys and key pairs that cannot work.
The crypto modules' test tasks are never taken from the build cache or up to date, so every build that asks for
them logs the report of its own machine.

## 2. Differential tests against independent implementations

On the JVM, kcoap's own code is compared with Bouncy Castle on random inputs: AES-CCM for every tag
and nonce length and the long-AAD encoding, AES-GCM and ChaCha20, SHA-3, SHAKE and KMAC256, and ML-KEM and ML-DSA, where
each side generates, encapsulates and signs for the other, and both must refuse the same changed public keys and
signatures and make the same secret of a changed ciphertext.

Certificate chains are judged twice more: by the JDK's PKIX validation, over thousands of chains made in the test that are
signed correctly and odd in some field (`PkixDifferentialTest`), and by OpenSSL, whose chains and verdicts are committed
and checked on every platform (`OpensslFixturesTest`, made by `tools/make-x509-fixtures.sh`). kcoap may refuse what they
trust, for the reasons the tests list, and never the other way round.

## 3. Fuzzing hostile input

Every decoder and verifier is fed thousands of mutated RFC messages and random bytes (with
`kcoap-testkit`'s `ByteMutator`, seeded so failures reproduce): CBOR, the UDP, TCP and WebSocket codecs,
the OSCORE option and OSCORE verification, and EDHOC message_1 to message_3. Each must fail only with
its own protocol exception, never with an index or state error, and a tampered protected message must
never verify. These run on every platform, natively included.

What protects a handshake before the peer is known gets more than changed bytes:

- `EdhocStateMachineTest` drives the Initiator and the Responder with every call and every message at every point of a
  handshake: early, late, twice, from another session and after an error. No key comes out of anything but a complete run,
  and a call out of order changes nothing.
- `EdhocMessageFuzzTest` changes the messages of every method with every cipher suite the platform runs, message_4 and the error message
  included, and `CoseFuzzTest` COSE keys, messages, CWT claims sets and tokens.
- `CombinedRequestFuzzTest` changes the EDHOC + OSCORE request of RFC 9668: it is refused cleanly, leaves at most one
  context, and the genuine request it was made from still arrives.

**Round trips.** `RoundTripPropertyTest` (messages, options, URIs, links), `CborFuzzTest`, `OscoreOptionPropertyTest` and
the fuzz tests above also hold the codecs against each other: what was encoded decodes to the same, and what decodes
encodes to the same bytes where the RFC allows one encoding only.

### Fuzzing a running client and server

The decoders are only the door. `EndpointFuzzTest` (kcoap-coap), `OscoreEndpointFuzzTest` (kcoap-oscore) and
`EdhocEndpointFuzzTest` (kcoap-edhoc-oscore) run a real `CoapServer` and real `CoapClient`s on kcoap-testkit's in-memory
network and connections, in virtual time, while somebody interferes with observations, block-wise and Q-Block transfers
and separate responses under way. Half of the clients have a response cache, and ask for some things again:

| Target | Who is there |
|---|---|
| `datagramServer` | three attackers that write their own messages: requests with every option, uploads with blocks lost, repeated and out of order, follow-ups, lists of missing blocks, Echo values, stray ACKs, Resets and responses, each sometimes changed |
| `datagramLoss` | two clients and an attacker; the network loses, repeats, delays and replays datagrams and sends them on from other addresses |
| `datagramChanges` | the same without the attacker, and messages are changed: type, code, token, Message ID, options added, dropped, repeated and resized, block numbers, sizes and M bits, Observe, payloads, bytes |
| `connections`, `connectionChanges` | the same two over TCP or WebSocket framing (RFC 8323): frames cut and joined, signaling messages put between them, connections refused and reset |
| `proxyLoss`, `proxyChanges` | kcoap-coap only: `datagramLoss` and `datagramChanges` with a [forward proxy](guide-client-server.md#a-proxy-for-other-servers) between the clients and the server |
| `oscore` | `datagramChanges` with OSCORE in front, sometimes with a restarted server, or a client whose context has another key; resources that ask for fresh requests (RFC 9175); replays of any age |
| `rederivation` | the same, but nobody stores a context (RFC 8613 Appendix B.2): the server loses all of them again and again, and clients give theirs up |
| `edhoc` | the clients get their OSCORE context from an EDHOC handshake over that network, sequential or combined (RFC 9668), while an attacker POSTs message_1, true and changed; fresh requests as well |

Every body says which request it answers and which part of it each 16 bytes are, so an answer that reaches another
request is seen. A round fails when

- a client whose messages nobody changes, or that OSCORE protects, gets an answer to another request, a part of one, or
  an older notification after a newer one (of a body in one message: later blocks are asked for without Observe, and nobody
  can say which state they are of);
- anything but a `CoapException` leaves a client, a call does not end, or a coroutine fails;
- a handler of POST or PATCH runs twice for one Message ID, or for one call that nobody else can make;
- an upload that nobody changed reaches its handler incomplete;
- input from a peer alone makes a record at ERROR ([logging.md](logging.md));
- an observer, exchange, transfer, deduplication entry or session is counted beyond its configured bound, or is left after
  its lifetime, or a coroutine after `close`;
- the server does not serve the next client, which does everything a client can do.

A round takes all its choices from one seed, tokens included; only a server's Echo values and the keys EDHOC generates are
the platform's random numbers. Under OSCORE and EDHOC, AES-CCM runs over a small mixing function in place of AES, which on
WebCrypto takes a promise per block. The tests run a few fixed seeds on every target; `LongFuzzTest`, on the JVM, runs as
many as it is told, from the clock's value on, so that every run tries others:

```bash
./gradlew :kcoap-coap:jvmTest :kcoap-oscore:jvmTest :kcoap-edhoc-oscore:jvmTest --tests '*LongFuzzTest*' -Pkcoap.fuzz=2000
./gradlew :kcoap-coap:jvmTest --tests '*LongFuzzTest.datagramLoss' -Pkcoap.fuzz=1 -Pkcoap.fuzz.seed=125
```

A failure names its target and seed, and the second command runs that seed alone; it then writes every log record and
event of the round to `<module>/build/fuzz/<target>-<seed>.log`. What a seed does changes with the fuzzer and with the
code it runs, so a defect it finds gets a test of its own beside the fix. `nightly.yml` runs it for about 20 minutes
every night. Gradle never reuses the result of a run with `kcoap.fuzz`, since it cannot see that the seeds are others.

One more test reads `kcoap.fuzz`: `AccumulatedVectorsJvmTest` of kcoap-crypto-pq then also makes the 10,000 signatures
of ML-DSA-65 and of ML-DSA-87, whatever the number is. The nightly run has it, too.

## 4. Live interop with libcoap and libedhoc

Containers built from `interop/` run the reference implementations, and JVM tests talk to them over real
sockets, with kcoap in each role: CoAP client and server against libcoap, over UDP, TCP, WebSockets and TLS
(`coaps+ws` as a client only), OSCORE client and server against libcoap, EDHOC Initiator and Responder against
libedhoc, post-quantum suite included. EDHOC over CoAP and the EDHOC + OSCORE request (RFC 9668), which neither has,
run against aiocoap and Eclipse Californium. `ImpairedPathInteropTest` puts a relay between the peers that loses,
duplicates, delays and reorders datagrams, drawn from a seed. See `interop/README.md`.

`SoftHsmInteropTest` of kcoap-crypto-keystore signs and agrees on secrets with keys in a PKCS#11 token, SoftHSM 2. A token's
library runs inside the process, where no container helps, so this one needs the package `softhsm2` on the machine.

Whether a missing Docker or image counts is a Gradle property:

- By default (`-Pkcoap.interop=optional`) the tests skip themselves without Docker or SoftHSM, so `./gradlew check` works
  on any machine.
- With `-Pkcoap.interop=required` a cross-test that did not run fails the build, which lists it and why it did not
  run. `scripts/test interop` sets it, and fails before the tests when Docker does not answer or an image does not
  build, and after them when none ran. CI and releases use that script, so a green interop job means every
  cross-test ran. The job then runs one cross-test without its image and expects that failure
  (`scripts/test interop-strict`).

A test task that contains cross-tests is never up to date and never comes from the build cache: Gradle cannot see
Docker or what an image holds. Unit runs (`-Pkcoap.tests=unit`), and modules without cross-tests, keep both.

`KCOAP_LIBCOAP_IMAGE`, `KCOAP_LIBEDHOC_IMAGE`, `KCOAP_AIOCOAP_IMAGE` and `KCOAP_CALIFORNIUM_IMAGE` run the tests against
other images than the pinned ones.

They need Docker's host network, so Linux, and one port: the browser-topology test (WP-I1) puts its device on
UDP port 5683 of a loopback address of its own, 127.a.b.c, since libcoap's proxy forwards only there, so
nothing may hold UDP 5683 on the wildcard address (a manual `coap-server -p 5683`, for example). Runs at the
same time, from several worktrees too, do not collide ([ADR 0009](adr/0009-browser-topology-interop.md)).

## Running the suites

`scripts/test` runs each suite with one command and prints a table of tests per target at the end, on CI also on
the job's summary page:

| Suite | Runs | Needs |
|---|---|---|
| `scripts/test unit` | levels 1–3 on every target the host builds (`allTests`): JVM, `linuxX64`, `js` and `wasmJs` on Node.js, and the Apple targets on macOS; then the [build checks](#build-checks) | a JDK |
| `scripts/test interop` | level 4, with every cross-test required to run | Docker, and the package `softhsm2` |
| `scripts/test interop-strict` | one cross-test without its image, which must fail | Docker |
| `scripts/test coverage` | every JVM test, the Kover HTML and XML reports, and the coverage floors | Docker for the interop share, which is skipped without it and otherwise required; then `softhsm2` too |
| `scripts/test apple` | the common tests on `macosArm64` and `iosSimulatorArm64`, and `checkKotlinAbi` with natively built Apple klibs | macOS with Xcode |
| `scripts/test linux-arm64 [part of a name]` | the common tests as programs for 64-bit ARM Linux, [on an ARM machine or in an emulator](#on-arm-linux) | on x64 Linux a JDK; on ARM Linux the linked programs |
| `scripts/test swift` | the Swift smoke test ([kcoap-swift-smoke](../kcoap-swift-smoke/README.md)): links the `KcoapSmoke` framework for macOS, compiles `SwiftSmoke.swift` against it with `xcrun swiftc` and runs it | macOS with Xcode |
| `scripts/test browser [command]` | the js tests of `kcoap-transport-ktor-websocket` in a headless browser against a JVM listener, then the `js` and `wasmJs` tests of every other module that has them in the same browser ([below](#the-same-tests-on-every-target)) | Chrome, Chromium or Firefox; for Safari see [there](#the-same-tests-on-every-target) |
| `scripts/test android [part of a name]` | the JVM and common tests of every module, and the sample app, [on an Android device or emulator](#on-an-android-device) | the Android SDK, and a device or `scripts/android-emulator` |
| `scripts/test images` | only builds the images of the interop peers | Docker |
| `scripts/test all` | unit, interop, coverage | Docker |

Extra arguments go to Gradle: `scripts/test interop --tests '*Oscore*'`.

The suites are selected with one Gradle property, so plain Gradle works too: `-Pkcoap.tests=unit`
leaves out the interop tests (classes named `*Interop*` or in an `interop` package), `interop` runs
only those, and `all` (the default) runs both. A cross-test must match one of the two names, or neither the unit
run leaves it out nor `-Pkcoap.interop=required` watches it.

```bash
./gradlew jvmTest -Pkcoap.tests=unit   # the JVM unit tests only
./gradlew linuxX64Test                 # the common tests as native code: Kotlin/Native runtime, OpenSSL crypto
./gradlew jsNodeTest wasmJsNodeTest    # the common tests as JavaScript and WebAssembly on Node.js, WebCrypto underneath
./gradlew koverHtmlReport              # coverage report: build/reports/kover/html/index.html
./gradlew koverVerify                  # fails when a module, or the library, is below its coverage floors
./gradlew checkAndroidApi              # every jvm jar against Android API level 26, without the Android SDK
./gradlew checkAndroidApiDependencies  # the libraries behind them, against the triaged baseline
```

The sample consumers are builds of their own, against `./gradlew publishToMavenLocal`:
`./gradlew -p samples/kmp-consumer build` ([samples/kmp-consumer](../samples/kmp-consumer/README.md)),
`./gradlew -p samples/jvm-consumer build run` and, from the POMs alone, `./gradlew -p samples/jvm-consumer/pom-only
build run` ([samples/jvm-consumer](../samples/jvm-consumer/README.md)),
`./gradlew -p samples/js-consumer build` with `-Pkcoap.browser=<browser command>` for its browser run
([samples/js-consumer](../samples/js-consumer/README.md)), and, with the Android SDK,
`./gradlew -p samples/android-consumer :app:assembleRelease :app:lint :app:test`
([samples/android-consumer](../samples/android-consumer/README.md)).

## Nightly soak

The Q-Block (RFC 9177) cross-tests include two soaks with 10 % loss on both sides of the wire, libcoap's
(`-l 10%`) and kcoap's (a lossy transport):

| Soak | Test | Each run |
|---|---|---|
| L9 | `LibcoapClientAgainstKcoapQBlockTest.l9UploadsAndBodiesAt10PercentLossBothWays` | `coap-client -L 7 -N -b 64` PUTs 3000 bytes to a kcoap server and GETs 3000 bytes from it: the upload is stored whole or not at all; the download is whole, given up by libcoap, or ends with one block written, which counts as its pinned deviation only when every block reached libcoap and kcoap served one body (one ETag, every block on a token that asked for it), and as a failure otherwise; never bytes that are not the body's; afterwards the server holds no partial body |
| K soak | `KcoapClientAgainstLibcoapQBlockTest.kSoakBodiesBothWaysAt10PercentLoss` | kcoap's client PUTs 1500 bytes to `coap-server -L 7` and GETs them back: the right body, a clean `CoapException`, or libcoap's plain 4.08 for three gaps; no exchange left |

A single run may fail cleanly: at 10 % loss either side may give up, and libcoap gives up bodies that kcoap handled
correctly. So both soaks also count the bodies that **recovered**, those that completed after blocks of them were lost
and asked for again. A body that lost nothing does not count, since it completes without any recovery.

| | Runs | Must recover | Where |
|---|---|---|---|
| ordinary | 3, then on until a body each way has recovered, at most 10 | one upload and one download | `scripts/test interop`, so every pull request and release |
| nightly | 20 | L9: eight uploads and eight downloads; K soak: five uploads and ten downloads | `nightly.yml`, or `-Pkcoap.soak=true` |

Measured on 2026-12-24 with these rules and libcoap 4.3.5b: in three K soaks of 20 runs, 12, 12 and 15 uploads and
19 or 20 downloads recovered (17 to 26 minutes each); in two of L9, 15 and 17 uploads and 19 and 18 downloads, of
which libcoap lost 12 and 13 afterwards (17 minutes each). At such rates the ordinary soaks miss a direction in ten
runs, and the nightly ones their number, less than once in a thousand times. With a client that ignores the server's
lists of missing blocks, or a server that sends empty ones, no upload recovers and the soak fails after its last
run. The K soak sends 1500 bytes because libcoap gives up an upload with three gaps: of 3000 bytes, it stored 12
bodies of 60.

```bash
scripts/test interop --tests '*QBlock*' -Pkcoap.soak=true                  # what runs at night: the Q-Block cross-tests
./gradlew :kcoap-coap:jvmTest -Pkcoap.tests=interop -Pkcoap.soak=true \
    --tests '*LibcoapClientAgainstKcoapQBlockTest.l9*' --tests '*kSoak*'    # the two soaks only
```

[`.github/workflows/nightly.yml`](../.github/workflows/nightly.yml) runs them every night and on request (Actions →
Nightly → *Run workflow*). It is a workflow of its own because `ci.yml` cancels a run in progress when another starts on
the same ref, and a `schedule` there would run every job. No pull request waits for it, so a failure needs somebody to
look: GitHub mails whoever last changed the schedule, and the run keeps the tests' output and libcoap's logs as the
artifact `soak-logs`. GitHub turns a schedule off after 60 days without a commit; Actions → Nightly turns it on
again.

Beside the soaks, the job *Endpoint fuzzing* runs [`LongFuzzTest`](#fuzzing-a-running-client-and-server) with seeds of
its own each night. A failure prints the seed, in the log and in the artifact `fuzz-reports`.

The kcoap-to-kcoap soaks run in every unit run on virtual time instead: `QBlockTest` (20 seeds at 10 % and 30 %
loss, 3000 bytes and 20 KiB, both ways), `QBlockClientSoakTest`, and under OSCORE `OscoreQBlockEndToEndTest`
(also protected notification bodies at 10 % loss with 20 to 50 ms of latency).

## Load

`kcoap-load` is a program that puts a kcoap server under load over real sockets on the JVM: UDP, TCP and WebSocket, plain,
with OSCORE, and after EDHOC handshakes. It is a module of the build, so a change of the API that breaks it does not
compile, but it is not published. Its own tests (`LoadProgramTest`, in every unit run) only show that it works; a run is
started by hand:

```bash
./gradlew :kcoap-load:installDist
kcoap-load/build/install/kcoap-load/bin/kcoap-load                       # the commands and their options
kcoap-load/build/install/kcoap-load/bin/kcoap-load soak --minutes=60     # with -Xmx256m unless JAVA_OPTS says otherwise
kcoap-load/build/install/kcoap-load/bin/kcoap-load bench --clients=1,16,256
kcoap-load/build/install/kcoap-load/bin/kcoap-load devices --peers=10000
```

| Command | What it does | It fails when |
|---|---|---|
| `soak` | Clients of every kind (each way with each protection, some through a proxy that loses, repeats and delays datagrams) GET, PUT and POST, send and fetch 100 KB block-wise, observe, cancel, run EDHOC again, then leave, vanish without a word or fall silent, and come back | a body is not the one asked for, a POST takes effect twice, a notification is older than the last, a call does not end, something fails without loss, a record at ERROR is logged, or, once everybody has left and every lifetime is over, the server still holds something or the heap, the threads or the descriptors are more than before |
| `bench` | Requests per second, p50 and p99, and CPU time and allocated bytes per request on each side, with the server in a process of its own | a request fails |
| `devices` | Thousands of clients with a socket each, that ask at intervals and observe, against a server in another process with the protocol's own lifetimes; prints its heap, its descriptors and the bounds it reached | an answer is wrong, a device cannot connect, or nobody is answered for a while |

Every body says which request it belongs to, so a block of another transfer or a mixed-up response is noticed. The soak
prints one line per interval with the heap after a collection, and writes class histograms (and, when something does not
end, the threads) to `--report`, by default `build/soak`. Before and after the load it waits for EXCHANGE_LIFETIME (247 s,
RFC 7252 §4.8.2), for which messages are remembered; `--latency=5` makes that a minute, for a quick look.

The results, and what to set for a server with many devices, are in [performance](performance.md).

## Build checks

Seven checks guard the build itself. `scripts/test unit` runs all seven after the tests, in the same
Gradle invocation, and `./gradlew check` includes all but the build-logic tests in each module that has
them:

| Check | Fails when | Fix |
|---|---|---|
| `checkKotlinAbi` | the public API of a published module differs from its dumps in `<module>/api` (`<module>.api` for the JVM, `<module>.klib.api` for every other target) | if the change is intended, `./gradlew updateKotlinAbi` and commit the dump diff with the change ([releasing.md](releasing.md#abi-dumps)) |
| `verifyCommonOnly` | a core module (`kcoap.core`) has files in a main source set other than `commonMain` | move the code to `commonMain`, or into an adapter module |
| `verifyNoServerEngine` | a ktor server engine (CIO, Netty, Jetty, Tomcat) appears in a Gradle module file or POM that `kcoap-transport-ktor-websocket-server` would publish, or on its JVM runtime classpath; the application chooses the engine (WP-W1) | keep the engine in the test source sets; `KtorWebSocketListener.start` takes it as a parameter |
| `checkAndroidApi` | a module's jvm jar, which Android apps use, calls a Java class, method or field that Android API level 26 (kcoap's minSdk, `android-minSdk` in the version catalog) lacks; animal-sniffer checks the jar against that level's API signature, and the jar's runtime classpath ships with it, so uses of it pass (PL-1) | use an API the level has, or move the code behind a capability check in an adapter module; raising minSdk is the owner's decision ([plan](plan-qblock-and-platforms.md) §4, question 8) |
| `checkAndroidApiDependencies` | the same check over a module's external jvm runtime dependencies (ktor, cryptography-kotlin, Bouncy Castle, ...) finds a use that [`gradle/android-api-dependencies.baseline`](../gradle/android-api-dependencies.baseline) does not list, typically after a library update; the baseline holds the uses triaged as safe in [samples/android-consumer](../samples/android-consumer/README.md#api-level-findings), by jar without version, class file and use (PL-1) | triage the new use there (kept by R8, reachable from kcoap, guarded?), then add the line the failure prints to the baseline; if it is not safe, keep the old library or raise minSdk |
| `verifyBomConstraints` | the POM or a variant of the Gradle module metadata that `kcoap-bom` publishes does not constrain exactly the multiplatform and JVM publications of the build at its version: a published module missing, an unpublished one listed, a wrong group or version, a variant without constraints (WP-C3) | the constraints are generated by `kcoap.bom` from the modules that apply `kcoap.publishing`, so fix the plugin or the module's plugins, never add a constraint by hand |
| `:build-logic:test` | a convention plugin no longer behaves as its Gradle TestKit fixtures expect | fix the plugin in `build-logic` |

The build-logic tests (`build-logic/src/test`) run small fixture builds with Gradle TestKit, in a TestKit
Gradle home under `build-logic/build/testkit`: a core fixture with a `jvmMain` file must fail
`verifyCommonOnly`, an adapter fixture with the same file must pass, `check` must depend on the
verification, a published fixture's Maven publications must carry `kcoap.group` and `kcoap.version`
(and the version given with `-Pkcoap.version`, as the release workflow passes it), and
`kcoap.unpublished` must remove the publication and the ABI tasks (and fail when it is applied after the
tier plugin). A multi-module fixture shaped like kcoap (a UNIVERSAL module, a JVM_LIBRARY one, an unpublished one
and a BOM) must publish a BOM that constrains exactly the two published modules' multiplatform and JVM artifacts,
with kcoap's POM, at the version `-Pkcoap.version` gives, and `verifyBomConstraints` must be part of the BOM's
`check` and fail on a stray and on a missing constraint and on a variant without constraints; and an application
that imports that BOM at 1.0.0 and uses a library built on one module at 2.0.0 must resolve every module at 2.0.0
(`BomPluginTest`). For the Android API level, a multiplatform fixture must get `checkAndroidApi` over its jvm
jar and `checkAndroidApiDependencies` over its libraries, both failing on violations, against the API 26
signature and in `check`; a jvm function that calls `java.util.HexFormat` (API 34) must fail its
`checkAndroidApi`; and a catalog whose API signature is not that of `android-minSdk` must fail the
build. Java fixtures test the task itself: a jar that calls `HexFormat` fails, also inside a `try`, one
that uses only level 26, its own classpath, lambdas and string concatenation passes, and a baseline lets
through exactly the uses it lists. One fixture compiles a Kotlin function, the Android ones a little
Java, and they take seconds, but the Kotlin plugin resolves the Kotlin standard libraries for them, and
the Android ones animal-sniffer and the API signature, from Maven Central into the TestKit Gradle home,
so the first run on a machine, or after `build-logic/build` is deleted, needs the network.

Both Android checks write everything they find to `<module>/build/reports/android-api/` (`jvm.txt`,
`dependencies.txt`), also what the baseline lists.

## Checks without a build

`.github/workflows/checks.yml` runs what needs no build of kcoap, on every push to `main` and every pull request. Each
check has a test that breaks what it looks for, since a gate that cannot fail would pass everything:

| Check | Fails when | Its test |
|---|---|---|
| `scripts/lint` | a Kotlin file breaks a rule of [`.editorconfig`](../.editorconfig) more often than [`gradle/lint-baseline.txt`](../gradle/lint-baseline.txt) allows ([code style](code-style.md#checked-by-a-machine)) | `scripts/lint-test` |
| `scripts/check-status` | README, [RFC compliance](rfc-compliance.md), [roadmap](roadmap.md), [checklist](checklist.md), SECURITY.md or a module README disagree about what is implemented, the checklist's summary does not count its rows, or a document cites a row that does not exist | `scripts/check-status-test` |
| shellcheck | a shell script has a warning | |
| actionlint | a workflow is wrong | |

`.github/workflows/vulnerabilities.yml` runs `scripts/check-vulnerabilities` every day, and when a dependency changes:
it fails when a library that ships with kcoap has a known vulnerability that is neither fixed nor in
[`gradle/accepted-vulnerabilities.txt`](../gradle/accepted-vulnerabilities.txt) with a reason
([SECURITY.md](../SECURITY.md)). `scripts/check-vulnerabilities-test` breaks each part of it. Gradle only lists the
libraries, without building them.

**CodeQL** (`.github/workflows/codeql.yml`) looks for security mistakes in kcoap's Kotlin, in the workflows, and in the
JavaScript and Python of the website, the samples and the tools, on every push to `main`, every pull request and once a
week. It compiles the JVM main source sets for that, since Kotlin is analysed while it compiles; code that only the
native and web targets have is not seen. A new Kotlin version needs a CodeQL that knows it: the job says so when it does
not. Until CodeQL supports Kotlin 2.5, this job compiles with 2.4.21, so kcoap's JVM code has to compile with both.
Findings are in the repository's Security tab and as comments on the pull request.

Three more workflows do not need a build either: the [test vectors](#1-rfc-test-vectors-byte-for-byte), the website
([web/README.md](../web/README.md)), and the sign-off on every commit of a pull request (`dco.yml`).

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `main` and every pull request:

| Job | Runner | Runs |
|---|---|---|
| Unit tests, build checks and coverage | Linux | `scripts/test unit` (with `checkKotlinAbi`, `verifyCommonOnly`, `verifyNoServerEngine`, `checkAndroidApi`, `checkAndroidApiDependencies` and the build-logic tests), the tests of the scripts (`scripts/summary-test`, `scripts/linux-arm64-tests-test`, `scripts/check-release-tag-test`, `scripts/check-central-upload-test`), then the [coverage floors](#coverage); the coverage of every module goes to the job summary |
| Unit tests on Windows | Windows | `jvmTest -Pkcoap.tests=unit`: the sockets, files and cryptography of the JVM there |
| Interop | Linux | `scripts/test interop` with freshly built images, then `scripts/test interop-strict` |
| Test programs for ARM Linux | Linux | `linkReleaseTestLinuxArm64`, and after `publishToMavenLocal` the same for [samples/kmp-consumer](../samples/kmp-consumer/README.md); hands the programs to the next job |
| Tests on ARM Linux | Linux on ARM | `scripts/test linux-arm64`, then `scripts/linux-arm64-tests samples/kmp-consumer` ([on ARM Linux](#on-arm-linux)) |
| Native tests | macOS | `scripts/test apple`, `checkKotlinAbi` included, then `scripts/test swift`: Swift builds a `CoapClientConfig` and catches a request timeout and a malformed URI as `NSError` |
| Tests in headless browsers | Linux, with the runner's Chrome and Firefox | `scripts/test browser google-chrome`: the js tests of `kcoap-transport-ktor-websocket` in Chrome against a JVM `KtorWebSocketListener` (`BrowserAgainstJvmListenerTest`), then the `js` and `wasmJs` tests of every other module; then the latter again in Firefox (`scripts/browser-tests firefox`); hands the compiled tests to the next job |
| Tests in Safari | macOS | `scripts/browser-tests safaridriver`: the `js` and `wasmJs` tests of every module but the js ones of `kcoap-transport-ktor-websocket` |
| Browser consumer | Linux, with the runner's Chrome | `publishToMavenLocal`, then [samples/js-consumer](../samples/js-consumer/README.md), a build of its own through `kcoap-bom`: `build -Pkcoap.browser=google-chrome`, which bundles the page with webpack in production mode, fails when the bundle exceeds its size budget (`checkBundleSize`), and runs the page's code on the JVM, the minified bundle on Node.js and the bundle in headless Chrome against the sample server, reading a resource with OSCORE over CoAP over WebSockets (WP-P1) |
| API reference | Linux | `dokkaGenerate` |
| Android consumer | Linux, with the runner's Android SDK | `publishToMavenLocal`, then [samples/android-consumer](../samples/android-consumer/README.md), a build of its own: `assembleRelease lint test` with AGP 9.4.1 at minSdk 26, R8 on the release variants of both flavors (classical, post-quantum) with no app rules, lint on the default variant, and the unit tests, which run the sample's tour on the JVM (PL-1); it also builds the app with kcoap's own tests |
| Android device | Linux, with KVM; one job for each of the API levels 26, 29, 33 and 36 | `scripts/android-emulator <level> scripts/android-device-tests` with the apps of the job before: [kcoap's tests on the device](#on-an-android-device), then the sample in both flavors as R8 shrank it (PL-2) |
| Multiplatform consumer | Linux, and macOS | `publishToMavenLocal`, then [samples/kmp-consumer](../samples/kmp-consumer/README.md), a build of its own for every target of kcoap: `build`, which compiles for all of them against the published archives, runs EDHOC and OSCORE over CoAP in memory and over UDP, and WebSockets, and fails when a target that the runner can run did not (`verifyTourRan`). On Linux that is the JVM, js, wasmJs and linuxX64, on macOS the JVM, js, wasmJs, macosArm64 and the iOS simulator; there it also links the test programs for an iPhone and for ARM Linux |
| JVM consumer | Linux | `publishToMavenLocal`, then [samples/jvm-consumer](../samples/jvm-consumer/README.md), a build of its own through `kcoap-bom` alone: `build run`, where `verifyKcoapFromBom` fails when a kcoap module on the runtime classpath has a version the BOM does not set, and `run` executes getting started's tour (a CoAP GET, an OSCORE GET, EDHOC then OSCORE over UDP on loopback) compiled to Java 17 bytecode; then the same program from the POMs alone, as Maven reads them (`pom-only`), where a POM dependency that is missing, has the wrong scope or names a multiplatform root artifact fails it (WP-P1) |

Every job has a time limit well above its slowest run, and a token that can only read. Test reports are uploaded as
artifacts, and the interop logs when an interop test fails; the Android job
uploads its lint and test reports, APKs and R8 mappings, the device jobs the tests' reports and the device's log, the
browser jobs the browser's log and results, the browser consumer its reports, bundle and the browser's
log, and the JVM consumer its reports when it fails. A release runs the same workflow first
([releasing](releasing.md)). Beside it run the soaks and the endpoint fuzzer every night
([above](#nightly-soak)), and the [checks without a build](#checks-without-a-build).

WP-P1 added the two consumer jobs. What was checked here, against a `publishToMavenLocal` of the same commit: both
samples build; the JVM consumer runs its tour, and fails as its README shows when a module is left out of the BOM or a
published module depends on an unpublished one (scratch copies of the local repository); the browser consumer's
bundle builds, its size check passes and fails one byte below either measurement, and its JVM and Node.js tests pass,
with `BrowserSmokeTest` driven by a stand-in browser command that runs the bundle on Node.js. What only the job
checks: the bundle in Chrome. Its merge gate is both jobs green on the pull request.

WP-W1 added the browser job and moved the WebSocket client to the Darwin engine on Apple; both were
written on Linux, where the Apple test binaries only compile and the browser tests ran in Firefox. Its
merge gate is the macOS job and the browser job green on the pull request. If
`NativeWebSocketLoopbackTest` or `DefaultEngineTest` fails on `macosArm64` or `iosSimulatorArm64`
because Darwin does not negotiate the subprotocol, Apple goes back to CIO: `DefaultClient.apple.kt`
names `CIO`, appleMain depends on `ktor-client-cio` instead of `ktor-client-darwin`, and the module
README records that the WebSocket client then neither brings up the iOS cellular radio nor honours VPN
On Demand.

## The same tests on every target

The common tests are one suite for every target: `linuxX64`, `linuxArm64`, `js` and `wasmJs` run the same ones, but for
the few of a platform's own (the job summary has the numbers). The JVM adds its own, such as the
differential and interop tests. Gradle downloads Node.js for the web tests; the browser test tasks are
off, because a browser run would need a headless browser wherever `check` runs. In browsers the same compiled
tests run with `scripts/test browser`, in CI in Chrome, Firefox and Safari. No Karma or bundler is involved: a page of
kcoap's own (`browser-tests.html`) loads the test executable and runs it with mocha, and
[`scripts/browser-tests`](../scripts/browser-tests) serves the page, starts the browser with a new profile for each
module and target, and writes the results as JUnit XML. The js tests of the WebSocket client need a server, so there
a ktor server in a JVM test does the same (`BrowserAgainstJvmListenerTest`).

```bash
scripts/test browser firefox                                          # compiles, then runs everything
scripts/browser-tests firefox kcoap-crypto-default kcoap-edhoc        # two modules, as they were compiled last
scripts/browser-tests --part HandshakeTest firefox kcoap-edhoc        # the tests with that in their name
```

Safari runs only on a Mac. It has no headless mode and no command that opens a page in a new profile, so the script asks
its WebDriver, which has to be allowed once:

```bash
sudo safaridriver --enable
scripts/browser-tests safaridriver                                    # what was compiled before, for example for Firefox
```

A test never asks which target it is on. Where a platform may lack an algorithm, the test asks the
backend (`crypto.supports(algorithm)`, `CipherSuite.isSupportedBy(crypto, method)`) and covers what is
supported, and the backend's own tests check that whatever is reported unsupported fails with
`UnsupportedAlgorithmException` and nothing else. `SuiteNegotiationTest` checks the answers themselves
on every target: for every EDHOC suite and method, `isSupportedBy` is true exactly when a loopback
handshake succeeds. On WebCrypto that leaves out:

| Test | Left out where unsupported | Unsupported on |
|---|---|---|
| `PlatformAeadTest.everyAeadRoundTripsAndRejectsTamperingOrIsUnsupported` | ChaCha20/Poly1305 round trip (checked to be unsupported instead) | WebCrypto |
| `OscorePartsTest.otherAeadAlgorithms` | the ChaCha20/Poly1305 context | WebCrypto |
| `RoundTripTest.everyMethodWithEverySuite` | suites 4 and 5 | WebCrypto |
| `AesBlockTest.ctrConstructionAgreesWithEcbOnRandomBlocks` | the whole test: no ECB to compare with | WebCrypto |

What must work everywhere is asserted, not probed: the mandatory AEADs, the classical key types and
signatures, EDHOC suites 2 and 3 (`PlatformAeadTest`, `CapabilitiesTest`, `CipherSuiteTest`).

## On ARM Linux

Kotlin/Native has no compiler that runs on ARM Linux, and Gradle has no test task for `linuxArm64`. So the test programs
are linked on x64 and run elsewhere. `allTests` leaves the target out; `check` and `build` compile for it and link nothing.

```bash
scripts/test linux-arm64                          # links all programs, then runs them in an emulator
scripts/test linux-arm64 HandshakeTest            # only the tests with that in their name

./gradlew :kcoap-oscore:linkReleaseTestLinuxArm64 # one module
scripts/linux-arm64-tests kcoap-oscore            # as it was linked last
```

[`scripts/linux-arm64-tests`](../scripts/linux-arm64-tests) runs the program of every module that builds for Linux, one
after the other, and writes the results as JUnit XML. It fails when a test fails, and also when a program is missing, ran
no test, ended before its last test, or is not aligned for memory pages of 64 KB: a Raspberry Pi 5, with pages of 16 KB,
could not start it, and GitHub's machine, with pages of 4 KB, would not notice. On ARM Linux, where CI runs it, the
programs run as they are. On x64 Linux it takes the emulator and the glibc 2.25 that Kotlin downloads with its compiler for
the target. `KCOAP_ARM64_EMULATOR` names others:

```bash
KCOAP_ARM64_EMULATOR="/path/qemu-aarch64-static -p 16384 -L /path/arm64" scripts/linux-arm64-tests kcoap-coap
```

`/path/arm64` is a directory with the glibc of an ARM system (the packages `libc6`, `libgcc-s1` and `libcrypt1`), and
`-p` the size of the memory pages that the emulator tells the program. On a fast desktop machine the 18 programs take 3
minutes to link and 8 in the emulator, 4 and a half of them for kcoap-coap.

- **These are release programs**, unlike the debug ones of the other native targets. Applications ship that kind, and for
  this target Kotlin links it in another way, without the code that nothing calls. A debug program is also so slow in an
  emulator that some tests run into `runTest`'s limit of a minute.
- **An emulated run says nothing about memory order.** ARM processors reorder what x64 does not, and the emulator on x64
  does not show it. Only the stress tests on a real ARM processor can: CI's ARM machine, or a Mac.
- **Nor does it say whether a kernel would load the program.** The emulator starts one that is aligned to 4 KB with every
  `-p`. For a Raspberry Pi 5 only the script's check of the alignment counts.
- **What CI runs is linked on x64 Linux from this build.** Releases are built on a Mac. `kmp-consumer` links the sample for
  ARM Linux there, from the Mac's archives, and nothing runs that program.
- The cross-tests with other implementations do not run on ARM.

## On an Android device

Android runs the JVM artifacts, on another virtual machine, another class library and other providers of cryptography
and TLS. So the tests run there as they are: `jvmTestJar` packs the compiled JVM and common tests of each module, and
[`samples/android-consumer/device-tests`](../samples/android-consumer/device-tests) makes one app of them and runs them
with JUnit 5 in an `Instrumentation` of its own. Compiled for the JVM and dexed, they are the same tests, among them the
[crypto conformance suite](../kcoap-crypto-testsuite/README.md) with its capability report, UDP, TCP and TLS on real
sockets with the device's Conscrypt in both roles, and the WebSocket client on CIO and OkHttp. The app adds what only
Android has:

| Test | Checks |
|---|---|
| `PlatformAlgorithmsTest` | the algorithms and EDHOC suites that each API level has to have, with `DefaultCryptoBackend` and with Bouncy Castle's |
| `EdhocExchangeTest` | EDHOC, then OSCORE over UDP, with a combined request, on suite 2 with the platform's algorithms and on suites 0 and 4 with Bouncy Castle's |
| `MainThreadTest` | CoAP over UDP, TCP and TLS by an app that does everything on its main thread, where Android forbids network access |
| `NetworkSecurityConfigTest` | `TlsTrust.Platform` follows the app's network security configuration, per domain |

After them, the sample app itself runs in both flavors, as R8 shrank it.

```bash
scripts/test android                                    # builds the apps and runs them on the device that adb sees
scripts/test android KtorTls,CapabilityReport           # only the tests with one of these in their names
scripts/android-emulator 26 scripts/test android        # beside an emulator of its own, which it starts and stops
```

`scripts/android-emulator` needs KVM and the Android SDK, installs the system image it lacks into that SDK, and starts
the emulator without a window on an empty device. What a device lacks does not fail a test: a test that ends because an
algorithm is missing counts as skipped, with the algorithm's name, and `PlatformAlgorithmsTest` keeps that from hiding
one that should be there. The tests that cannot run on Android at all are listed with the reason in
[`not-on-android.txt`](../samples/android-consumer/device-tests/src/main/assets/not-on-android.txt), and the interop
tests stay out, since they need Docker. The results are in `build/android/<API level>/`, with the device's log.

## Coverage

Every module has a floor for its line coverage and one for its branch coverage, and so has the library as a whole.
They are in one table, [`gradle/coverage-floors.txt`](../gradle/coverage-floors.txt), and `koverVerify` fails below
them: each module's own against the unit tests that module runs itself, the root project's against the unit tests of
all modules together. A module whose tests live in another one names it (`tested-by:`, as
`kcoap-transport-ktor-websocket-server` does), and that module's tests count for it. A module that is well covered therefore cannot hide one that is not, and the total leaves out
the modules only tests use (`kcoap-testkit`, `kcoap-crypto-testsuite`), which have floors of their own. A module
without an entry does not configure, so a new module gets its floors with its first commit.

New code comes with tests for every public behaviour and error path, so the floors only go up. After adding tests:

```bash
./gradlew koverXmlReport -Pkcoap.tests=unit   # a report per module, and the library's
scripts/coverage-summary                      # every module's coverage next to its floor
scripts/coverage-summary --raise              # the same, and raises the floors that can go up; commit the diff
```

The floors stay half a point below the coverage, or two lines or branches where that is more: a few branches depend
on timing or on random input, and in a small module each is a point. CI prints the table on the unit job's summary
page. It measures with `-Pkcoap.tests=unit`, so raise the floors from such a run: the interop tests cover more.

## Writing tests

- Name the test after the expectation, or after the RFC section its vector comes from.
- Use `runTest` for anything that suspends; time-dependent code takes an injected clock or runs on the
  test dispatcher's virtual time.
- A CoAP endpoint reads "now" from `CoapEndpointConfig.timeSource` and waits with the delays of its
  scope's dispatcher, so the two must be one clock. Under `runTest`, run the endpoint in
  `backgroundScope` and pass `CoapEndpointConfig { timeSource = testScheduler.timeSource }` (the test
  fixtures `StackFixture` and `ReliableFixture` do). With the default `TimeSource.Monotonic` there,
  retransmissions, lifetimes and request timeouts disagree, and the endpoint logs one warning: "The
  endpoint's timeSource does not advance with its dispatcher's clock".
- Cryptography can really suspend (WebCrypto answers through promises). While it does, `runTest` finds
  nothing to run and jumps virtual time to the next timer, so a handshake under CoAP timers would see
  retransmissions and timeouts fire. Tests that run real cryptography under timers wrap the backend in
  `InstantCrypto` (`kcoap-edhoc-oscore` tests), and advance time with `delay`, not `advanceTimeBy`.
- A JVM test that runs longer than five minutes fails with its name (JUnit's default timeout, set in
  `KcoapBuild.kt`); `runTest` and Mocha stop a common test after one. A test that needs longer says so with
  `@Timeout`, as the two soaks do. A cross-test gives every `docker` command a limit of its own and removes the
  container when that is up (`Libcoap.client`, `Docker` in `kcoap-oscore`'s jvmTest): killing `docker run` alone leaves
  the container running, and a `coap-client` in it goes on sending into the next test.
- A test of what happens when a callback or a transport throws also throws an error of JavaScript itself, which is no
  `Exception` on `js` and `wasmJs` (`throwNativeError()` in `kcoap-coap`'s commonTest).
- Code that can be wrong without failing, such as a cache that serves an old state, also gets a test with random
  steps that compares every result with a model of what was allowed, and that fails when a run checked nothing
  (`ResponseCacheRandomTest` in `kcoap-coap`).
- Code on the platform's TLS is tested on Android's too: `PlatformTls.ANDROID.asPlatform { }` (`kcoap-transport-ktor`'s
  jvmTest) puts Conscrypt, built for a JVM, in the place of the JDK's while a block runs. That is not a run on a
  device.
- Choose algorithms by capability, never by target, and keep regexes valid in JavaScript's Unicode
  mode (escape a literal `]`, `{` or `}`).
- Keep fixed keys and randomness explicit, so a failure reproduces exactly.

## Concurrency stress tests

Virtual time runs everything on one thread, so it never shows a race between threads. Code that is shared
between coroutines (registries, connection pools, the endpoint's lifecycle) also gets a stress test with
`kcoap-testkit`'s `Stress` helper, in commonTest, so it runs on a thread pool on the JVM and
Kotlin/Native and interleaves at suspension points on JS and Wasm:

- `Stress.run(iterations, parallelism, timeout) { ... }` runs the body a bounded number of times on the
  real `Dispatchers.Default`, several iterations at once, and fails the test when they do not finish
  within the real-time `timeout`, so a deadlock fails instead of hanging the build. An iteration that
  throws, or is cancelled from inside (a `withTimeout` in it that expires), fails the run. Each
  iteration gets a `background` scope for the endpoints it creates, cancelled when it ends.
- `Stress.race(a, b, ...)` starts several actions at the same moment and returns each one's `Result`, so
  the test checks that the loser of a race failed the documented way (`CoapException` with `CLOSED`, for
  example) rather than hanging or leaking.
- Endpoints under stress use the real clock: the default `TimeSource.Monotonic`, never
  `testScheduler.timeSource`, because their dispatcher is a real one. Keep the iterations bounded (tens,
  not thousands) and wait for invariants with `withTimeoutOrNull(...) ?: fail(...)`.
- What must hold whatever the threads do is checked where it counts. kcoap-oscore's `NonceStressTest` watches the cipher
  itself (`NonceRecorder`): no nonce is used twice with one key, by an endpoint that is client and server at once, across
  restarts, and by freshness challenges.
- `kcoap-coap`'s `ConcurrencyStressTest` shows the pattern: close racing requests, observe collectors,
  observer churn against the bounds, the connection pool and connection setup. `QBlockStressTest` does the
  same for Q-Block bodies: five bodies at once both ways (Non-confirmable and Confirmable, an upload answered
  in Q-Block2) that arrive whole and leave no exchange or partial body, `close()` racing bodies, and
  notification bodies of a resource changed from three coroutines at once, whole and in order. They run on
  the thread pools of `jvmTest` and `linuxX64Test`, and on the event loop of the web targets.
