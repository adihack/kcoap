# Platforms

What kcoap offers on each runtime, where the runtimes differ: the targets and the minimum versions the build sets,
which modules build where, which algorithms and EDHOC suites each target runs, how the UDP and TCP sockets behave,
the TLS each runtime has, what mobile apps must handle, and what a browser bundle weighs. The protocol code is the
same everywhere: every core module is common Kotlin, and only the adapters around runtime-bound libraries build for
fewer targets ([target-architecture.md](target-architecture.md) §3.10). Which modules a use case needs is in
[getting started](getting-started.md#which-modules-to-add).

Four sample consumers, each a Gradle build of its own that takes kcoap from Maven Local as an application would, are
built in CI: [samples/jvm-consumer](../samples/jvm-consumer/README.md) (a JVM application through `kcoap-bom`, CoAP,
OSCORE and EDHOC over UDP on loopback), [samples/android-consumer](../samples/android-consumer/README.md) (an Android
app at minSdk 26 with R8), [samples/kmp-consumer](../samples/kmp-consumer/README.md) (a library for all of kcoap's
targets, which runs EDHOC and OSCORE on each that CI can run) and
[samples/js-consumer](../samples/js-consumer/README.md) (a browser page with OSCORE over CoAP over WebSockets, its
production bundle under a [size budget](#bundle-size) and run in headless Chrome).

## Targets and minimum versions

| Target | Runtime | Minimum | Where it is set and checked |
|---|---|---|---|
| `jvm` | JVM servers and desktops | Java 17 | The jvm classes are Java 17 bytecode (`jvmTarget`, `-Xjdk-release=17` in `KcoapBuild.kt`): they run on Java 17 or newer, and a consumer compiles to Java 17 or newer, since Kotlin inlines kcoap's inline functions only into bytecode of the same target or newer. CI runs the tests on Java 21, and builds [samples/jvm-consumer](../samples/jvm-consumer/README.md) to Java 17 bytecode against the published artifacts |
| `jvm` | Android | API level 26 (Android 8.0) | `android-minSdk` in [gradle/libs.versions.toml](../gradle/libs.versions.toml). `checkAndroidApi` checks every jvm jar against the API 26 signature and `checkAndroidApiDependencies` the libraries behind them; CI builds [samples/android-consumer](../samples/android-consumer/README.md) at minSdk 26 with R8 and lint, and runs [kcoap's tests](testing.md#on-an-android-device) and the shrunk sample on emulators at API levels 26, 29, 33 and 36. Not run on a physical device or on ARM |
| `iosArm64`, `iosSimulatorArm64` | iPhone, and the simulator on Apple-silicon Macs | none set by kcoap | The build sets no deployment target, so Kotlin/Native's default for Kotlin 2.5.0 applies and the app's own deployment target governs; the minimum iOS version is an open decision. Arm64 only: no `iosX64` or `macosX64` |
| `macosArm64` | Apple-silicon Macs | none set by kcoap | As for iOS. The Apple targets are compiled and tested only on macOS, in the CI `apple` job (`scripts/test apple`); Linux cross-compiles their klibs for the ABI dumps |
| `linuxX64` | Linux servers and gateways | none set by kcoap | OpenSSL 3 comes linked into the binary (cryptography-kotlin's prebuilt provider) |
| `linuxArm64` | Linux gateways with a 64-bit ARM processor and a 64-bit system, such as a Raspberry Pi | glibc 2.25 | As `linuxX64`, from the same code. CI runs the common tests on an ARM server ([testing](testing.md#on-arm-linux)). [How to build for a device, and what it needs](#a-device-with-arm-linux) |
| `js` | Browsers and Node.js | none set by kcoap | Needs WebCrypto, which browsers offer in secure contexts (HTTPS or `localhost`), and the runtime's WebSocket. The common tests run on Node.js 24.16.0, the version the Kotlin Gradle plugin 2.5.0 downloads; they also run in headless Chrome and Firefox in the CI `browser` job and in Safari in the `safari` job ([testing](testing.md#the-same-tests-on-every-target)), and so does the production bundle of [samples/js-consumer](../samples/js-consumer/README.md) (Chrome in the CI `js-consumer` job), whose size has a [budget](#bundle-size) |
| `wasmJs` | Browsers and Node.js | none set by kcoap | As for `js`, plus what Kotlin/Wasm needs of the runtime (WebAssembly garbage collection). The common tests run on Node.js 26.2.0, the Kotlin Gradle plugin's version for Wasm, and in the same browsers as those of `js` |

A project for the JVM or Android needs Kotlin 2.4 or newer: kcoap is built with Kotlin 2.5.0, and a Kotlin compiler
reads metadata at most one minor version ahead of its own. A project for any other target needs Kotlin 2.5, the first
to read the archives that kcoap publishes for them ([ADR 0024](adr/0024-kotlin-archives.md);
[versioning](versioning.md#platform-and-toolchain-minimums) says how a raised minimum is released). Building kcoap
itself needs a JDK 17 or newer, and a Mac with Xcode for the Apple artifacts.

Not built ([target-architecture.md](target-architecture.md) §3.10 and §5): `mingwX64` (deferred; on Windows the jvm
artifacts run), tvOS and watchOS (on demand), the x64 Apple targets and `androidNative` (not planned; Android apps use the
jvm artifacts), and socket transports for Node.js: one js artifact serves browsers and Node.js, so sockets in it
would ship to browsers.

### Modules per target

| Tier | Targets | Modules |
|---|---|---|
| UNIVERSAL | every target above | the cores (kcoap-common, kcoap-crypto, kcoap-cbor, kcoap-cose, kcoap-transport, kcoap-coap-message, kcoap-coap, kcoap-oscore, kcoap-edhoc, kcoap-edhoc-oscore), kcoap-crypto-default, kcoap-crypto-pq, kcoap-crypto-keystore, kcoap-transport-ktor-websocket, kcoap-testkit, kcoap-crypto-testsuite |
| SOCKETS | `jvm`, the Apple targets, `linuxX64`, `linuxArm64`; not `js` or `wasmJs` | kcoap-transport-ktor (UDP, TCP, and on the JVM and Android `coaps+tcp`, client and server), kcoap-transport-ktor-websocket-server |
| JVM_LIBRARY | `jvm` | kcoap-crypto-bc |

kcoap-bom has no code; kcoap-dtls (UNIVERSAL) is built and tested but not published until its engine exists.

### A device with ARM Linux

Kotlin has no compiler that runs on ARM Linux. A program for it is built on x64 Linux or on a Mac with Apple silicon, and
copied to the device as one file. Kotlin builds for it on x64 Windows too, which was not tried with kcoap. A project named
`gateway`:

```kotlin
// build.gradle.kts
plugins {
    kotlin("multiplatform") version "2.5.0"
}

repositories {
    mavenCentral()
    // And GitHub Packages with your token: "Add kcoap to a build" in getting-started.md.
}

kotlin {
    linuxArm64 {
        binaries.executable() // starts the main() that is in no package
    }
    sourceSets {
        linuxArm64Main.dependencies {
            implementation(project.dependencies.platform("dev.kcoap:kcoap-bom:0.2.0-rc2"))
            implementation("dev.kcoap:kcoap-edhoc-oscore")
            implementation("dev.kcoap:kcoap-crypto-default")
            implementation("dev.kcoap:kcoap-transport-ktor")
        }
    }
}
```

```kotlin
// src/linuxArm64Main/kotlin/Main.kt
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.transport.ktor.KtorUdpTransport
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking

fun main() = runBlocking<Unit> {
    CoapServer(KtorUdpTransport.bind("0.0.0.0", 5683), this) {
        resource("hello") { get { CoapResponse.content("Hello") } }
    }
    awaitCancellation()
}
```

```bash
./gradlew linkReleaseExecutableLinuxArm64
scp build/bin/linuxArm64/releaseExecutable/gateway.kexe pi@raspberrypi:
ssh pi@raspberrypi 'chmod +x gateway.kexe && ./gateway.kexe'
```

A project with more targets keeps the shared code and dependencies in `commonMain`, as [getting
started](getting-started.md#add-kcoap-to-a-build) shows. What the file needs of the device:

| | Needs | How that is known |
|---|---|---|
| System | a 64-bit one with glibc 2.25 or newer, such as Debian from version 10 on, Ubuntu from 18.04 on, or the 64-bit Raspberry Pi OS (`dpkg --print-architecture` says `arm64`) | the symbols that the program asks for: `getentropy`, for OpenSSL, is of 2.25. In an emulator kcoap's tests ran with the glibc of 2.25, 2.27 and 2.39; with 2.23 those that link OpenSSL do not start. Not musl, so not Alpine or OpenWrt |
| Libraries | glibc's own, `libgcc_s.so.1` and `libcrypt.so.1`, as on x64 | Debian and Ubuntu have them installed. Some other systems have `libcrypt.so.1` in a package of its own |
| OpenSSL | nothing installed | 3.6.0 is linked in. As on x64, it reads the system's `/etc/ssl/openssl.cnf` if there is one. Where that file allows FIPS algorithms only, OSCORE and EDHOC fail: start the program with `OPENSSL_CONF=/dev/null` in its environment there |
| Kernel | Linux 4.9 or newer | what Kotlin's toolchain is made for; the program says so itself. Not tried with a kernel that old |
| Memory pages | 4, 16 or 64 KB | the parts of the program are aligned to 64 KB, which `scripts/linux-arm64-tests` reads from every test program; neither the emulator nor CI's machine would refuse one that is not. With 4 KB alignment a program would not start on a Raspberry Pi 5, whose usual kernel has pages of 16 KB |
| Processor | any 64-bit ARM one (ARMv8.0-A) | the instructions beyond that are all in OpenSSL, such as those for AES and SHA and the vectors of SVE, and it asks the kernel first. A Raspberry Pi 4 and older ones have none for AES, so encryption is slower there |

By this it should run on every Raspberry Pi with a 64-bit system: the 3, 4, 5, 400, 500, Zero 2 W and the Compute
Modules from 3 on. **No such board was tested**: the tests run on a server's ARM processor in CI, and in an emulator. It
does not run on the older boards, nor on a 32-bit Raspberry Pi OS, which many of the newer ones have. For Kotlin,
`linuxArm64` is a target of tier 2, which JetBrains builds but may not test
([Kotlin's list](https://kotlinlang.org/docs/native-target-support.html)).

## Algorithms and EDHOC suites per target

Each crypto backend's tests extend the conformance suite of
[kcoap-crypto-testsuite](../kcoap-crypto-testsuite/README.md), which asks the backend every capability question on
every target it builds for, checks that each answer is true (what it says it runs works, what it says it lacks throws
`UnsupportedAlgorithmException`), and prints a capability report into the build log. These are the report's lines,
copied from runs of

```bash
./gradlew :kcoap-crypto-default:jvmTest :kcoap-crypto-default:linuxX64Test :kcoap-crypto-default:jsNodeTest \
    :kcoap-crypto-default:wasmJsNodeTest --tests 'dev.kcoap.crypto.DefaultCryptoBackendConformanceTest'
./gradlew :kcoap-crypto-bc:jvmTest --tests 'dev.kcoap.crypto.bc.BouncyCastleConformanceTest'
```

on Linux x86-64 with JDK 21.0.13, at the commit that wrote this page (WP-C3). Those of `linuxArm64` came later, with the
target, from `scripts/linux-arm64-tests kcoap-crypto-default` in an emulator:

```
[jvmTest] kcoap-crypto capabilities of DefaultCryptoBackend: AEAD yes AES_CCM_16_64_128, AES_CCM_16_64_256, AES_CCM_64_64_128, AES_CCM_64_64_256, AES_CCM_16_128_128, AES_CCM_16_128_256, AES_CCM_64_128_128, AES_CCM_64_128_256, A128GCM, A192GCM, A256GCM, CHACHA20_POLY1305; no none
[jvmTest] kcoap-crypto capabilities of DefaultCryptoBackend: key types yes X25519, X448, P256, P384, ED25519; no ML_KEM_512, ML_KEM_768, ML_KEM_1024, ML_DSA_44, ML_DSA_65, ML_DSA_87
[jvmTest] kcoap-crypto capabilities of DefaultCryptoBackend: signatures yes ES256, ES384, EDDSA; no ML_DSA_44, ML_DSA_65, ML_DSA_87
[jvmTest] kcoap-crypto capabilities of DefaultCryptoBackend: KEMs yes none; no ML_KEM_512, ML_KEM_768, ML_KEM_1024
[jvmTest] kcoap-crypto capabilities of DefaultCryptoBackend: hashes yes SHA_256, SHA_384, SHAKE256; no none
[linuxX64Test] kcoap-crypto capabilities of DefaultCryptoBackend: AEAD yes AES_CCM_16_64_128, AES_CCM_16_64_256, AES_CCM_64_64_128, AES_CCM_64_64_256, AES_CCM_16_128_128, AES_CCM_16_128_256, AES_CCM_64_128_128, AES_CCM_64_128_256, A128GCM, A192GCM, A256GCM, CHACHA20_POLY1305; no none
[linuxX64Test] kcoap-crypto capabilities of DefaultCryptoBackend: key types yes X25519, X448, P256, P384, ED25519; no ML_KEM_512, ML_KEM_768, ML_KEM_1024, ML_DSA_44, ML_DSA_65, ML_DSA_87
[linuxX64Test] kcoap-crypto capabilities of DefaultCryptoBackend: signatures yes ES256, ES384, EDDSA; no ML_DSA_44, ML_DSA_65, ML_DSA_87
[linuxX64Test] kcoap-crypto capabilities of DefaultCryptoBackend: KEMs yes none; no ML_KEM_512, ML_KEM_768, ML_KEM_1024
[linuxX64Test] kcoap-crypto capabilities of DefaultCryptoBackend: hashes yes SHA_256, SHA_384, SHAKE256; no none
[linuxArm64Test] kcoap-crypto capabilities of DefaultCryptoBackend: AEAD yes AES_CCM_16_64_128, AES_CCM_16_64_256, AES_CCM_64_64_128, AES_CCM_64_64_256, AES_CCM_16_128_128, AES_CCM_16_128_256, AES_CCM_64_128_128, AES_CCM_64_128_256, A128GCM, A192GCM, A256GCM, CHACHA20_POLY1305; no none
[linuxArm64Test] kcoap-crypto capabilities of DefaultCryptoBackend: key types yes X25519, X448, P256, P384, ED25519; no ML_KEM_512, ML_KEM_768, ML_KEM_1024, ML_DSA_44, ML_DSA_65, ML_DSA_87
[linuxArm64Test] kcoap-crypto capabilities of DefaultCryptoBackend: signatures yes ES256, ES384, EDDSA; no ML_DSA_44, ML_DSA_65, ML_DSA_87
[linuxArm64Test] kcoap-crypto capabilities of DefaultCryptoBackend: KEMs yes none; no ML_KEM_512, ML_KEM_768, ML_KEM_1024
[linuxArm64Test] kcoap-crypto capabilities of DefaultCryptoBackend: hashes yes SHA_256, SHA_384, SHAKE256; no none
[jsNodeTest] kcoap-crypto capabilities of DefaultCryptoBackend: AEAD yes AES_CCM_16_64_128, AES_CCM_16_64_256, AES_CCM_64_64_128, AES_CCM_64_64_256, AES_CCM_16_128_128, AES_CCM_16_128_256, AES_CCM_64_128_128, AES_CCM_64_128_256, A128GCM, A192GCM, A256GCM; no CHACHA20_POLY1305
[jsNodeTest] kcoap-crypto capabilities of DefaultCryptoBackend: key types yes X25519, X448, P256, P384, ED25519; no ML_KEM_512, ML_KEM_768, ML_KEM_1024, ML_DSA_44, ML_DSA_65, ML_DSA_87
[jsNodeTest] kcoap-crypto capabilities of DefaultCryptoBackend: signatures yes ES256, ES384, EDDSA; no ML_DSA_44, ML_DSA_65, ML_DSA_87
[jsNodeTest] kcoap-crypto capabilities of DefaultCryptoBackend: KEMs yes none; no ML_KEM_512, ML_KEM_768, ML_KEM_1024
[jsNodeTest] kcoap-crypto capabilities of DefaultCryptoBackend: hashes yes SHA_256, SHA_384, SHAKE256; no none
[wasmJsNodeTest] kcoap-crypto capabilities of DefaultCryptoBackend: AEAD yes AES_CCM_16_64_128, AES_CCM_16_64_256, AES_CCM_64_64_128, AES_CCM_64_64_256, AES_CCM_16_128_128, AES_CCM_16_128_256, AES_CCM_64_128_128, AES_CCM_64_128_256, A128GCM, A192GCM, A256GCM; no CHACHA20_POLY1305
[wasmJsNodeTest] kcoap-crypto capabilities of DefaultCryptoBackend: key types yes X25519, X448, P256, P384, ED25519; no ML_KEM_512, ML_KEM_768, ML_KEM_1024, ML_DSA_44, ML_DSA_65, ML_DSA_87
[wasmJsNodeTest] kcoap-crypto capabilities of DefaultCryptoBackend: signatures yes ES256, ES384, EDDSA; no ML_DSA_44, ML_DSA_65, ML_DSA_87
[wasmJsNodeTest] kcoap-crypto capabilities of DefaultCryptoBackend: KEMs yes none; no ML_KEM_512, ML_KEM_768, ML_KEM_1024
[wasmJsNodeTest] kcoap-crypto capabilities of DefaultCryptoBackend: hashes yes SHA_256, SHA_384, SHAKE256; no none
[jvmTest] kcoap-crypto capabilities of BouncyCastleCryptoBackend: AEAD yes AES_CCM_16_64_128, AES_CCM_16_64_256, AES_CCM_64_64_128, AES_CCM_64_64_256, AES_CCM_16_128_128, AES_CCM_16_128_256, AES_CCM_64_128_128, AES_CCM_64_128_256, A128GCM, A192GCM, A256GCM, CHACHA20_POLY1305; no none
[jvmTest] kcoap-crypto capabilities of BouncyCastleCryptoBackend: key types yes X25519, X448, P256, P384, ED25519, ML_KEM_512, ML_KEM_768, ML_KEM_1024, ML_DSA_44, ML_DSA_65, ML_DSA_87; no none
[jvmTest] kcoap-crypto capabilities of BouncyCastleCryptoBackend: signatures yes ES256, ES384, EDDSA, ML_DSA_44, ML_DSA_65, ML_DSA_87; no none
[jvmTest] kcoap-crypto capabilities of BouncyCastleCryptoBackend: KEMs yes ML_KEM_512, ML_KEM_768, ML_KEM_1024; no none
[jvmTest] kcoap-crypto capabilities of BouncyCastleCryptoBackend: hashes yes SHA_256, SHA_384, SHAKE256; no none
```

The Bouncy Castle lines are `BouncyCastleCryptoBackend` around `DefaultCryptoBackend` on the JVM. The js and wasmJs
lines are Node.js's WebCrypto (24.16.0 and 26.2.0); the AES-CCM answers there come from the common-code CCM on
WebCrypto's AES-CTR, and SHAKE256 from the common-code Keccak, on every target.

`PostQuantumCryptoBackend` of [`kcoap-crypto-pq`](../kcoap-crypto-pq/README.md) around any of these backends answers yes
for the three ML-KEM and the three ML-DSA parameter sets and leaves the other answers as they are. It is common code and
asks nothing of the platform, so it adds suite -24 on every target.

The same as a matrix, with the EDHOC cipher suites that follow from it (`CipherSuite.isSupportedBy(crypto, method)`:
the suite's AEADs, hashes, key exchange and, for a method where a side signs, its signature algorithm):

| | JVM (JDK) | JVM with `kcoap-crypto-bc` | `linuxX64`, `linuxArm64` (OpenSSL 3) | `js`, `wasmJs` on Node.js | Apple (CryptoKit, CommonCrypto) | Browsers | Android | Android with `kcoap-crypto-bc` |
|---|---|---|---|---|---|---|---|---|
| AES-CCM (all eight COSE variants), AES-GCM 128/192/256 | yes | yes | yes | yes | CI only | yes, but no 192-bit AES keys in Chrome | yes | yes |
| ChaCha20/Poly1305 | yes | yes | yes | **no** | CI only | **no** (WebCrypto has none) | from Android 10 (API 29) on | **yes** |
| P-256, P-384 with ECDH and ECDSA | yes | yes | yes | yes | CI only | yes | yes | yes |
| X25519 | yes | yes | yes | yes | CI only | Chrome, Firefox and Safari: yes | on Android 16 (API 36); **no** on 13 and before | **yes** |
| Ed25519 | yes | yes | yes | yes | CI only | Chrome, Firefox and Safari: yes | **no**, on 16 neither | **yes** |
| ML-KEM-512/768/1024, ML-DSA-44/65/87 | with `kcoap-crypto-pq` | **yes** | with `kcoap-crypto-pq` | with `kcoap-crypto-pq` | with `kcoap-crypto-pq` | with `kcoap-crypto-pq` | with `kcoap-crypto-pq` | **yes** |
| SHA-256, SHA-384, SHAKE256 | yes | yes | yes | yes | CI only | yes | yes | yes |
| **EDHOC suites**, and -24 wherever `kcoap-crypto-pq` is added | 0–6, 24 | 0–6, 24, -24 | 0–6, 24 | 0–3, 6, 24 | CI only | Chrome, Firefox and Safari: 0–3, 6, 24; without X25519 and Ed25519 2, 3 and 24 | **2, 3 and 24**, from Android 10 on also 5; on Android 16 also 6, and 0, 1 and 4 with method 3, where nobody signs | 0–6, 24, -24 |

- **ES384 on Linux native** has a small timing leak that is not fixed yet
  ([SECURITY.md](../SECURITY.md#not-fixed-es384-signatures-on-linux-native)).
- **Apple: CI only.** The Apple targets run the same suite in the CI `apple` job, whose log carries their report
  lines; this page was written on Linux and does not copy them.
- **Android** is measured on emulators with AOSP's system images at API levels 26, 27, 28, 29, 33 and 36, where the
  conformance suite runs as part of [kcoap's tests on a device](testing.md#on-an-android-device), which print the same
  report. Levels between them are not measured, and a device with other providers than AOSP's may answer otherwise.
  The providers below cryptography-kotlin are the device's. By its sources, Conscrypt has ChaCha20/Poly1305 at API 28
  too, under a name that cryptography-kotlin does not ask for; at API 33 it has X25519 as `XDH` only, which
  cryptography-kotlin does not ask for either. No provider of API 33 or 36 has Ed25519. Capability filtering keeps what
  is missing from being offered.
- **An Android app that has to speak suite 0, 1, 4 or 6**, or has Ed25519 or X25519 credentials, takes
  `BouncyCastleCryptoBackend(DefaultCryptoBackend())` from [`kcoap-crypto-bc`](../kcoap-crypto-bc/README.md): it has
  X25519, Ed25519 and ChaCha20/Poly1305 where the platform lacks them, and leaves everything else to the platform.
  Without it, P-256 credentials work on every Android, with suites 2 and 3, which every implementation of EDHOC has to
  support (RFC 9528 §8).
- **Browsers** are measured in headless Chrome and Firefox and in Safari, js and wasmJs, by CI's browser jobs
  ([testing](testing.md)), whose logs have the same report. All have X25519 and Ed25519, none X448; Chrome refuses
  AES keys of 192 bits, which no EDHOC suite needs, and the others take them. WebCrypto's coverage differs per browser
  and version, so `supports(...)` asks at runtime, and the backend memoizes per instance.
- **Safari** takes a P-256 or P-384 private key only with its public half. A key that kcoap generated or imported has it;
  give it to a `SoftwarePrivateKey` that you make yourself. Up to 0.2.0-rc1 kcoap did not pass it on, so there these
  curves, and EDHOC suites 2, 3, 6 and 24, do not run in Safari. Safari also rejects every Ed25519 signature over an empty
  message, which no protocol of kcoap's has.
- **Suite 25** (X448, Ed448, SHAKE256) runs nowhere: kcoap's crypto layer does not model Ed448. Suite -24 is
  libedhoc's private post-quantum suite of draft-ietf-lake-pqsuites (ML-KEM-512, ML-DSA-44). No platform has its
  algorithms through cryptography-kotlin; they come from `kcoap-crypto-pq` on every target, or from `kcoap-crypto-bc` on
  the JVM and Android ([which when](../kcoap-crypto-pq/README.md#which-module-when)).

EDHOC asks these questions itself: an Initiator offers and a Responder accepts only the suites the backend runs, and
a Responder that cannot run the selected suite answers with error code 2 and the suites it can
([ADR 0001](adr/0001-crypto-capabilities.md)). An application asks the same way, `crypto.supports(algorithm)` and
`CipherSuite.isSupportedBy(crypto, method)`, before it offers a suite or provisions a key type; the Android sample
prints its device's answers ([samples/android-consumer](../samples/android-consumer/README.md)).

## UDP and TCP sockets per target

`kcoap-transport-ktor` offers the same transports on every target that has sockets, and the same tests run on the
JVM, on `linuxX64` and, in CI, on `linuxArm64`, `macosArm64` and the iOS simulator. Underneath they differ:

| | JVM, Android | Linux native, Apple |
|---|---|---|
| Socket calls | ktor-network 3.6.3 on Java NIO | kcoap's own calls to the operating system, waiting on ktor's selector, because ktor's native sockets leave out IPv6 addresses ([why](../kcoap-transport-ktor/README.md#why-ktor-network-and-where-not)) |
| Bound to `0.0.0.0`, the default | IPv4 and IPv6 peers, unless `java.net.preferIPv4Stack` is set | IPv4 peers only; an IPv6 peer is refused with `IllegalArgumentException` |
| Bound to `::` | IPv4 and IPv6 peers | IPv4 and IPv6 peers, whatever `net.ipv6.bindv6only` says |
| Sockets a process can have | as many as it may have open files | only those with a **descriptor below 1024**, whatever `ulimit -n` says; files count too |
| Binding a TCP port again after a restart | at once (`SO_REUSEADDR`, which the JDK leaves out on Windows) | at once (`SO_REUSEADDR`) |
| Largest UDP datagram sent | 65 507 bytes | Linux 65 507 bytes; Apple 9216 bytes unless the system is set up otherwise |

**The limit of 1024 on the native targets.** ktor's selector waits with `pselect`, whose sets hold no greater
descriptor, and it cannot go on when it gets one. kcoap therefore refuses such a socket: `KtorTcpListener` closes
the connection at once and logs a warning, and `KtorTcpConnector`, its `connect` and both `bind` functions throw an
`IOException`. The connections and transports that are open go on. A gateway for more clients runs on the JVM or in
several processes; `ReliableTransportConfig.maxConnections`, 900 by default, leaves room for the process's other files
and refuses a client with a reason. Lower it where the process has several endpoints or many files. ktor's CIO engine, on
which the WebSocket transports run natively, waits on the same selector without such a guard, so there `maxConnections`
is what keeps the process below the limit. HTTP connections that never become a WebSocket are ktor's own and count
nowhere: put a reverse proxy that limits them in front of a native WebSocket server that strangers reach.

**WebSockets, by platform.** ktor queues frames without a limit and takes frames of up to 2 GiB unless it is told
otherwise. `KtorWebSocketConnector()` and `KtorWebSocketListener.start` tell it: eight frames in each queue, and no frame
above 1 MiB until the connection is up, and then none above the endpoint's Max-Message-Size (at least 64 KiB, so that a
message a little too large gets an Abort that says why). An `HttpClient` or a ktor server of the application's own
keeps the application's settings; `coapOverWebSockets` logs a warning when they have no limit, and for clients the
[module's README](../kcoap-transport-ktor-websocket/README.md#limits-for-a-client-of-your-own) has the settings for each
engine. ktor's JVM writer has room for 1024 frames more whatever it is told, so kcoap waits, after every 64 KiB it
sends, until they are written to the socket; what a peer that does not read makes ktor keep is then bounded in bytes.

ktor's CIO client, the default one on the JVM and Linux, starts to read before it sets the frame limit. A frame that a
server sends together with its answer to the opening handshake is read under ktor's own limit of 2 GiB. It takes memory
for the bytes that arrive, not for the length it announces, so a server that wants to fill the client's memory this way
has to send that much. Every later frame is read under kcoap's limit.

| | JVM, Android | Linux native | Apple | `js`, `wasmJs` |
|---|---|---|---|---|
| A server that sends faster than the client reads | waits | waits | waits | fills the page's memory: the browser's WebSocket delivers messages without asking |
| A server that does not read what the client sends | the client waits | waits | waits | fills the page's memory: the runtime buffers what it is given, and ktor does not ask how much (`bufferedAmount`). `writeStallTimeout` does not notice either, and a keep-alive Ping waits behind all of it, so `keepAliveInterval` may give up a slow link on which much was sent |
| A server that sends faster than the client reads, on ktor's OkHttp engine | fills the heap, or ends the connection once the queue is full, as the application sets it: OkHttp delivers messages without asking | — | — | — |
| Frame limit | ktor's, by the frame's header; on ktor's OkHttp engine none, and the endpoint aborts on a message above its Max-Message-Size once it is read | the same | URLSession's, set to the same value | the runtime's own; the endpoint aborts on a message above its Max-Message-Size |
| `KtorWebSocketListener.start("::1")` | listens on the loopback interface | refused: ktor 3.6.3 leaves out the address of a native IPv6 socket and would listen on every interface. `localhost` is 127.0.0.1 there | as Linux | no server |
| `KtorWebSocketConnector` to an IPv6 host | connects | does not work on ktor's CIO engine, for the same reason: an address fails, and by ktor's source a host name that has only an IPv6 address leads to the local host | on URLSession: connects | connects |

ktor's CIO server closes a socket only once its peer took what is in the buffers, up to about 1 MiB in ktor and what the
system buffers. kcoap ends such a connection after `writeStallTimeout`, but the socket stays open until the client
reads, disconnects or vanishes, or the server stops, and no longer counts towards `maxConnections`. A server
that faces clients it does not trust runs `coap+ws` behind a reverse proxy with a send timeout. ktor's CIO client keeps
the socket to a server that stopped reading in the same way, until the server goes away or the `KtorWebSocketConnector`
closes, which a client that connects again and again to such a server has to do.

**Signals on the native targets.** ktor's selector ends the process when a signal handler interrupts it
(`pselect failed, EINTR`). Linux runs the handler for a signal to the process on the main thread, so this takes a
process that blocks the signal there. Such a one blocks it before it opens a transport, since threads inherit that, and
takes it with `sigwait`.

**IPv6 link-local addresses** need the interface that leads to the peer: `fe80::1%eth0`, or its index as in
`fe80::1%2`. Peers are reported with the interface's name, or as the application last sent to them. In a URI the `%` is
written `%25`, which `DnsEndpointResolver` reads: `coap://[fe80::1%25eth0]/`. The host of a parsed URI is in lower
case, so an interface whose name has capital letters goes by its index there.

**Host names.** The TCP connectors look the host of a `coap+tcp` or `coaps+tcp` URI up themselves. For `coap` the
application chooses `DnsEndpointResolver` ([guide](guide-client-server.md#a-client)). Both ask the platform
(`InetAddress` or `getaddrinfo`) on threads of their own, at most 16 lookups at a time.

## TLS support per runtime

kcoap takes TLS from each runtime's own stack, in its connectors and listeners
([ADR 0003](adr/0003-tls-in-connectors.md)). A CoAP client sends a `coaps+tcp` or `coaps+ws` request only when
a connector or listener of its endpoint serves that scheme, which a transport does only when it runs TLS, and only
to a peer reached over TLS; otherwise the call fails with `CoapException(TRANSPORT_UNAVAILABLE)` before anything is
sent. `coaps` (DTLS) is refused everywhere until kcoap's DTLS engine exists.

Everything below was checked with ktor 3.6.3. "Not run" means the code path exists but no test of kcoap's runs it
against a TLS server.

### Clients

| Runtime | `coaps+tcp` (RFC 8323 §8.2) | `coaps+ws` (RFC 8323 §8.4) |
|---|---|---|
| JVM | `KtorTlsConnector` (kcoap-transport-ktor) on the JDK's TLS, JSSE ([ADR 0018](adr/0018-tls-from-the-platform.md)). Tested against a JSSE server (`KtorTlsConnectorTest`) and cross-tested with libcoap 4.3.5b on OpenSSL 3.0 (`KcoapClientAgainstLibcoapTlsTest`) | Not on the default client: `KtorWebSocketConnector()` does not list `coaps+ws`, since its CIO engine's TLS, ktor-network-tls, does not check names fully (below; `DefaultConnectorCoapsWsTest`). A connector on an `HttpClient` the application passes serves it, on that client's TLS and trust (for CIO, `https { trustManager }`). Cross-tested with libcoap 4.3.5b on a CIO client that trusts the test authority (`KcoapClientAgainstLibcoapTlsTest`) |
| Android | The same jar as the JVM; `TlsTrust.Platform` checks the chain with the host through `X509TrustManagerExtensions`, so the app's network security configuration applies per domain. TLS is Android's own: ALPN from API level 29 on, so below it only port 5684 is reached (below), and TLS 1.3 where the system has it, also from 29 on. The TLS tests of the JVM run on emulators too ([testing](testing.md#on-an-android-device)), and the domains and pins of a network security configuration in `NetworkSecurityConfigTest` there | As on the JVM, with an `HttpClient` on OkHttp and [its limits](../kcoap-transport-ktor-websocket/README.md#limits-for-a-client-of-your-own) (`OkHttpWebSocketTest`, on a JVM and on emulators, without TLS); `coaps+ws` has not run on Android |
| Linux native | None: ktor-network-tls has no TLS there, its handshake throws "TLS sessions are not supported on Native platform." (`NativeTlsUnavailableTest`) | None: the default client's CIO engine fails the same way, so `KtorWebSocketConnector()` does not list `coaps+ws` and a CoAP client refuses it before resolving the host (`LinuxSecureWebSocketTest`) |
| Apple (iOS, macOS) | None, for the same reason: the 3.6.3 klibs for `macosArm64` and `iosArm64` hold the same stub, and `NativeTlsUnavailableTest` checks it in the macOS CI job (`scripts/test apple`) | The Darwin engine, on URLSession's TLS and the system's trust store; the default connector lists `coaps+ws` (`DefaultEngineTest`); not run against a TLS server |
| Browsers | None: no sockets | The browser's own `wss`; the default connector lists `coaps+ws` (`DefaultEngineTest`); not run against a TLS server |
| Node.js | None: the socket transports are not built for js | The runtime's WebSocket through ktor's Js engine, listed as on browsers; not run against a TLS server |

What the `coaps+tcp` client does, and what it does not:

- **Server authentication by certificate** (RFC 8323 §9.1's Certificate mode). The chain must be valid under the
  platform trust store (`TlsTrust.Platform`: the JDK's `cacerts` or `javax.net.ssl.trustStore`; on Android the
  system's CAs as the app's network security configuration admits them for the host, `<domain-config>` and
  `<pin-set>` included, checked through `android.net.http.X509TrustManagerExtensions`) or under trust anchors the application
  gives (`TlsTrust.Anchors`), and must name the host by its subjectAltName (RFC 9525 §6: DNS names with a wildcard
  only as the whole left-most label, IP addresses by their octets, never the Common Name).
- **No revocation check of its own** (CRL or OCSP): kcoap turns none on, and the JDK's default is none.
- **A pinning hook** (`CertificatePinner`) on top of that, with SPKI SHA-256 pins built in (RFC 7469 §2.4).
- **TLS 1.3 and 1.2**, with the three suites of TLS 1.3 and ECDHE with AES-GCM for 1.2 (RFC 9325 §4.2). The extended
  master secret (RFC 7627) and the renegotiation indication (RFC 5746) are sent, as RFC 9325 §3.5 requires. No RFC 7925
  CCM_8 suite, which JSSE does not have.
- **ALPN `coap`** (RFC 8323 §8.2), offered always. On a port other than 5684 the server has to select it, or the
  connection fails; `TlsClientConfig.allowsAnyPortWithoutAlpn` lets a server through that does not. Android has ALPN
  from API level 29 on: below it, a port other than 5684 is refused before connecting unless that is set.
- **A client certificate** for a server that asks for one (`TlsClientConfig.identity`). No PreSharedKey or RawPublicKey
  mode.
- **Server Name Indication** for host names, never for IP literals (RFC 6066 §3). A host name JSSE does not accept, such
  as one with an underscore, is sent without it. So is a name without a dot on Android, all but `localhost` from API
  level 29 on; the certificate is checked against it all the same.
- **A full handshake every time**, 10 seconds at most (`handshakeTimeout`). No session is resumed, and a server that
  asks for a renegotiation is refused.
- **A stream that ends without the server's close_notify fails** (RFC 8446 §6.1), since anybody on the path could have
  cut it. A fatal alert is in the exception, with its name.
- **kcoap sends close_notify too, except on Android 8.0 and 8.1**, whose engine gives none out once it is closed. A
  peer that insists on it takes the end of such a connection for a cut one. A CoAP endpoint has the Release message by
  then, which says that the end is orderly (RFC 8323 §5.5). An alert, for a certificate that the app refuses, goes out
  on every level.
- **Certificates are checked, and the client's key signs, on `Dispatchers.IO`**, never on the thread that sends the
  request, which in an app may be the main one.

ktor-network-tls, the TLS of ktor's CIO client, does not check a server's name as RFC 9525 §6 requires, neither a host
name nor an IP address (`CioWebSocketNameCheckTest`). `KtorTlsConnector` does not rely on that check and applies
RFC 9525 §6 itself; the WebSocket connector's default client therefore serves no `coaps+ws` on the JVM and Android. An
application that passes a CIO client for it should trust only an authority that issues certificates to the
application's own servers and with nothing but DNS names in them, not the public authorities; or it passes a client on
an engine whose TLS checks names.

### Servers

kcoap serves `coaps+tcp` itself on the JVM ([ADR 0018](adr/0018-tls-from-the-platform.md)); everything else ends TLS in
front of kcoap ([ADR 0010](adr/0010-server-side-tls.md)).

| Runtime | `coaps+tcp` | `coaps+ws` |
|---|---|---|
| JVM, Android | `KtorTlsListener` (kcoap-transport-ktor) on JSSE. Tested against JSSE clients (`KtorTlsListenerTest`), on Android's provider too, on a JVM and on emulators (`AndroidTlsTest`), and on the JVM cross-tested with libcoap 4.3.5b on OpenSSL 3.0 (`LibcoapClientAgainstKcoapTlsTest`). Or a TLS-terminating reverse proxy in front of `KtorTcpListener` | `KtorWebSocketListener` in an application whose ktor engine runs TLS (Netty or Jetty), with the scheme `coaps+ws`, which closes any session that did not arrive over TLS; or with `coap+ws` behind a TLS-terminating proxy. Neither is tested over TLS in kcoap |
| Linux native, Apple | A TLS-terminating reverse proxy in front of `KtorTcpListener`, the recommended way for native gateways | A TLS-terminating proxy: the CIO server engine has no TLS |
| Browsers, Node.js | No listeners | No listeners |

What the `coaps+tcp` listener does:

- **Its certificate** comes from a key store or a `X509ExtendedKeyManager` (`TlsIdentity`), so the private key can stay
  in hardware and a key manager can choose among several.
- **Client certificates** are not asked for, optional or required (`TlsClientCertificates`), and are checked against the
  trust given with that. The certificate is the client's `peerIdentity`, a `PeerIdentity.Certificate`, for access
  policies and handlers. TLS checks that the authority vouches for it, not who it is: what a client may do is for the
  application to decide.
- **ALPN `coap`** is selected when a client offers it. One that does not is refused on ports other than 5684, unless
  `TlsServerConfig.allowsAnyPortWithoutAlpn` is set, as for a listener behind a port mapping from 5684. On the JVM a
  client that offers other protocols only gets the alert `no_application_protocol` (RFC 7301 §3.2); on Android, whose
  TLS sends none, its connection is closed after the handshake.
- **Handshakes run beside each other**, 128 at a time and 10 seconds each by default, so clients that stall do not keep
  others waiting. What `ReliableTransportConfig` limits comes after that. A failed handshake is logged at DEBUG.
- **Closing the listener** leaves its connections open, as with plain TCP.

Behind a proxy the listener keeps the plain scheme it speaks (`coap+tcp`, `coap+ws`), listens only where the proxy
reaches it, and sees every client as `PeerIdentity.None`, so servers authorize by OSCORE or EDHOC identity.

### Terminating TLS in front of kcoap

A `coaps+tcp` server on a native target, and a `coaps+ws` server anywhere, terminates TLS in front of kcoap
([ADR 0010](adr/0010-server-side-tls.md)); on the JVM it is the other way to serve `coaps+tcp`, for example where
certificates are managed at the proxy. The options, for every runtime the listeners build for:

- **`coaps+tcp`: a TCP proxy that terminates TLS**, such as HAProxy, nginx's `stream` module, stunnel or Envoy,
  configured to offer ALPN `coap` (RFC 8323 §8.2), forwarding plain `coap+tcp` to a `KtorTcpListener`.
- **`coaps+ws`: an HTTPS reverse proxy that forwards WebSocket upgrades** to a `KtorWebSocketListener` speaking
  `coap+ws`; or, on the JVM, the listener mounted in a ktor application whose engine runs TLS (Netty or Jetty with an
  SSL connector), created with the scheme `coaps+ws`, which closes any session that did not arrive over TLS. Neither
  is tested over TLS in kcoap.
- **A proxy in front of `KtorWebSocketListener`** passes the browser's `Host` header on (nginx:
  `proxy_set_header Host $http_host`), so that the listener knows the pages of its own origin from others and refuses
  those (RFC 6455 §10.2, [ADR 0023](adr/0023-web-origins.md)). With another `Host`, and for a page that comes from
  somewhere else, the page's origin goes into `allowedOrigins`.
- **Behind any proxy**, bind the plain listener only where the proxy reaches it (the loopback interface or a private
  network), so the `coaps` origin is never reachable in plaintext, and keep the plain scheme on the listener, as the
  table above says. Authorize by OSCORE or EDHOC identity (`AccessPolicy.MessageSecurityRequired`, the default with
  message security), which reaches kcoap end to end; the client's TLS identity ends at the proxy.

DTLS (`coaps`) is kcoap's own engine, which comes last (roadmap E1); no runtime offers a `coaps` server or client in
kcoap until then.

## Bundle size

A browser application downloads kcoap's js code with the page, so the build keeps a budget for it
([target-architecture.md](target-architecture.md) §3.10): [samples/js-consumer](../samples/js-consumer/README.md)
is a minimal browser client with OSCORE (kcoap-coap, kcoap-oscore, kcoap-crypto-default and
kcoap-transport-ktor-websocket, through `kcoap-bom`), compiled by the Kotlin/JS IR compiler and bundled by webpack in
production mode, and its `checkBundleSize`, part of its `check` and of the CI `js-consumer` job, fails when the bundle
exceeds the budget in [bundle-budget.properties](../samples/js-consumer/bundle-budget.properties):

| `js` bundle | Measured (0.2.0, 2026-12-31) | Budget |
|---|---:|---:|
| Minified, as served | 1 360 187 bytes (1.30 MiB) | 1 428 480 bytes (1 395 KiB) |
| gzip, level 9 | 366 722 bytes (358 KiB) | 386 048 bytes (377 KiB) |

- **Margin.** The budget is the measurement plus 5 %, rounded up to a whole KiB: room for the work packages still to
  come in kcoap-coap and for dependency updates, while a new module or library in the bundle (EDHOC adds two) fails
  the check. The measurement is every `.js` file webpack writes, without source maps; gzip is `java.util.zip` at
  level 9, within a few bytes of `gzip -9`. Kotlin 2.5.0, ktor 3.6.3, webpack 5 as the sample's
  `kotlin-js-store/yarn.lock` pins it.
- **Growth.** 0.1.0 measured 1 149 569 and 316 415 bytes; 0.2.0 is 18 % larger (16 % with gzip), most of it
  kcoap's own code ([the sample's README](../samples/js-consumer/README.md#bundle-size)).
- **Where the bytes go**, from the source map, approximately: kcoap's modules about 19 %, ktor's client and HTTP code
  10.5 %, kotlinx-coroutines 6 %, kotlinx-serialization and cryptography-kotlin 3 % each, the standard library and
  kotlinx-io 3 %, and more than half compiler-generated code and code without a mapping, spread over all of them
  ([the sample's README](../samples/js-consumer/README.md#bundle-size)).
- **To re-measure**, `./gradlew publishToMavenLocal`, then `./gradlew -p samples/js-consumer checkBundleSize`, which
  prints both sizes and writes them to `samples/js-consumer/build/reports/bundle-size.txt`. A change that is meant to
  grow the bundle raises the budget, this table and the sample's README in the same commit.
- **wasmJs** has no budget yet: a Kotlin/Wasm production bundle needs Binaryen, which the Kotlin Gradle plugin
  downloads, and WP-P1 added nothing that needs a new download. It runs the same common code; its size is not
  measured.

## Mobile lifecycle

Phones suspend apps, change networks and sleep. Only the application knows when, so it tells kcoap, with one call. Set up
like this, a client goes on after all of that by itself:

```kotlin
val client = CoapClient(ReopeningTransport.open { KtorUdpTransport.bind() }, scope)
// when the device joined another network, and when the app is back in the foreground:
client.endpoint.networkChanged()
// instead of observe:
client.observeWithRetry(request) { showOffline() }.collect { show(it) }
```

None of this has run on a physical phone yet. A keepalive that depends on the battery (roadmap E9) is not built.

**What kcoap does when the network goes away.**

- **A datagram transport that fails ends its endpoint**, unless it is a `ReopeningTransport`. When `receive` of the UDP
  transport throws (a socket the system closed or reclaimed, a network that went away), the endpoint ends with
  `closeCause` `CoapException(TRANSPORT_FAILED)`: pending requests, observations and the server fail, and every later
  call fails at once with that reason (`awaitClosed()` tells the application when).
- **A `ReopeningTransport`** opens another socket instead, with the function that it was given, and the endpoint goes on.
  Observations register again. A Confirmable request that was not acknowledged is sent again from the new socket; the
  server takes it for a new one, so a POST can run twice if its answer was lost with the old socket, unless OSCORE
  protects it. One that was acknowledged waits for an answer that went to the old port, and times out. When opening fails
  it tries again, after one second at first and once a minute in the end. It is for UDP, not for a DTLS transport.
- **A closed connection** (TCP, TLS, WebSocket) fails the exchanges on it with `CONNECTION_CLOSED` and ends its
  observations; the next request opens a new connection. `ReliableTransportConfig.idleTimeout` (30 s) releases
  connections this side opened, and `keepAliveInterval` (off by default) sends a CoAP Ping on a quiet connection and
  aborts it when nothing answers: each Ping wakes the radio, so set it no shorter than the NAT and proxy timeouts
  require. A server does the same to a client that was silent for ten minutes (`acceptedIdleTimeout`), so a phone that was
  suspended for longer finds its connection closed, and its observations with it. A slow link is no reason: a Ping gets
  the time that what was sent before it needs, at 1 MiB per `writeStallTimeout` (17 KB/s by default). A server whose
  clients take data all the time and more slowly than that needs a longer `writeStallTimeout`; on the JVM that timeout
  itself would drop them, since ktor's sockets show progress in steps of 1 MiB.
- **An observation over UDP hears nothing from a server that is gone.** So it registers again once the last state is
  older than its Max-Age, and then goes on or fails ([observing for good](guide-client-server.md#observing-for-good)).
  Over a connection it fails with `CONNECTION_CLOSED` when the connection does.
- **`CoapEndpoint.networkChanged()`** finds out at once what would otherwise take minutes: observations over UDP register
  again, unless Q-Block carries them, connections that the client opened get a Ping and are dropped when nothing comes back within `pingTimeout`, and
  `observeWithRetry` ends its pause.
- **A new address is a new peer.** The server keys exchanges, observations and block-wise state by the client's
  `Endpoint` (its address and port over UDP), so after a network change it no longer knows the client's
  observations until they register again, and an EDHOC handshake in progress has to start again (its pending session is
  bound to the address that sent message_1). OSCORE contexts are not bound to addresses and keep working; until DTLS Connection IDs
  (RFC 9146, with E1) there is no rebinding below OSCORE.
- **Q-Block bodies** in flight end with their exchange; a body is not resumed across endpoints.
- **A response cache may think too little time has passed.** A client with `CoapClientConfig.responseCache` ages what it
  keeps by the endpoint's monotonic clock, which on Android stands still in deep sleep and may elsewhere, so what was
  fresh before a long sleep can still look fresh after it.
- **So may the limits of OSCORE without a store** (`ServerRederivation`, `ClientRederivation`). The server takes the
  request that brings new keys for 186 seconds at most, and a sleep does not count. On the client a POST or PATCH may
  fail once more after a long sleep.

**What the app must do.**

- **Give the endpoint a scope that matches its lifetime**: the process (an `Application`-level scope on Android, the
  app's on iOS) for contexts and endpoints that outlive a screen, not an Activity's or a view's. Cancelling the scope
  closes the endpoint.
- **Call `client.endpoint.networkChanged()`** when the app is back in the foreground and when the system reports another
  network: on Android in `onAvailable` of a `ConnectivityManager.NetworkCallback`, on iOS in the handler of an
  `NWPathMonitor`. It costs a message or two for each observation and connection.
- **Call `CoapClient.clearCache()` on resume** when the client has a response cache, for the reason above.
- **Keep OSCORE sequence numbers durable.** The process can be killed at any moment, so a pre-shared context's
  `SequenceNumberStore` must be durable before `store()` returns, and one context name has one live
  `SecurityContext` per process; an app with several servers needs a store for each
  ([kcoap-oscore](../kcoap-oscore/README.md#writing-a-durable-store);
  [samples/android-consumer](../samples/android-consumer/README.md#what-an-app-needs)). With `ClientRederivation` the
  app stores nothing, if the server has Appendix B.2 too
  ([getting started](getting-started.md#oscore-with-pre-shared-keys)). EDHOC-derived contexts are
  fresh per handshake and use `EphemeralSequenceNumberStore`; after a restart the app runs EDHOC again.
- **Android.** In Doze and App Standby the system suspends network access outside maintenance windows, so
  retransmissions run out and requests fail with `TRANSMISSION_TIMEOUT` or `RESPONSE_TIMEOUT`; an observation whose
  state got old meanwhile fails, too, and `observeWithRetry` goes on. UDP needs the `INTERNET` permission even on the
  loopback interface; multicast (not built yet) would need a `MulticastLock`.
- **iOS and macOS.** A suspended app's sockets may be reclaimed by the system (Apple's TN2277), which ends a UDP
  endpoint when the app resumes, unless it has a `ReopeningTransport`. kcoap-transport-ktor uses BSD sockets, which do
  not bring up the cellular radio by themselves and do not trigger VPN On Demand; the WebSocket client runs on
  URLSession (the Darwin engine), which does. Talking to devices on the local network needs the Local Network permission
  (`NSLocalNetworkUsageDescription`). A Network.framework adapter for these cases is roadmap E10.
- **Browsers.** A tab in the background may be throttled or frozen, and a closed WebSocket fails its exchanges with
  `CONNECTION_CLOSED`; the next request reconnects.
