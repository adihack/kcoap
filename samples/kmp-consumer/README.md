# Multiplatform consumer sample

A Kotlin Multiplatform library that uses kcoap as any other would: from a Maven repository, with one version for every
kcoap module, set by `kcoap-bom`, and with its code in `commonMain`. It has every target that kcoap has. A CoAP server
and a client run in one process, EDHOC authenticates the client and agrees on the keys, and OSCORE protects the
request that follows. It is a Gradle build of its own, outside kcoap's, so that it sees only what kcoap publishes.

kcoap publishes what is for iOS, macOS, Linux, js and wasmJs as one archive per module
([ADR 0024](../../docs/adr/0024-kotlin-archives.md)). kcoap's own build never reads those archives, and the other
samples use the jars or js alone. This one shows that the archives work, on Linux and on macOS, where releases are
built (the CI jobs `kmp-consumer` and `linux-arm64`, [testing](../../docs/testing.md#continuous-integration)).

## What it needs

**Kotlin 2.5 or newer**, which is the first to read the archives. Kotlin 2.4.21 stops with "Unsupported Kotlin Archive
(.kar) used" and says to upgrade. A project for the JVM or Android alone needs Kotlin 2.4 and never sees an archive.

## What it checks

| | |
|---|---|
| Compilation | [Tour.kt](src/commonMain/kotlin/dev/kcoap/sample/kmp/Tour.kt), once in common code and once for each target, iPhone included |
| `TourTest`, on every target | EDHOC and OSCORE over CoAP on the in-memory network of `kcoap-testkit`, with the platform's own cryptography, and a WebSocket client on the platform's engine |
| `SocketTourTest`, on the JVM, Linux and Apple | the same tour over UDP on the loopback interface, and a request over WebSockets to kcoap's listener |
| `verifyTourRan` (part of `check`) | that the tour ran on every target this machine can run: a test task that finds no tests passes |

Linux runs the JVM, js, wasmJs (both on Node.js) and linuxX64. A Mac runs macosArm64 and the iOS simulator in place of
linuxX64. For the other targets `build` compiles, but links no test program. A Mac links the one for an iPhone, which
has nothing here to run on, with `linkDebugTestIosArm64`.

Gradle runs no tests on `linuxArm64`, since Kotlin has no compiler for ARM Linux. Either machine links the test program
when asked to, and `scripts/linux-arm64-tests` runs it, on an ARM machine as in CI or in an emulator
([testing](../../docs/testing.md#on-arm-linux)):

```bash
./gradlew -p samples/kmp-consumer linkReleaseTestLinuxArm64
scripts/linux-arm64-tests samples/kmp-consumer
```

## Building it

```bash
./gradlew publishToMavenLocal                 # in the repository root: kcoap into ~/.m2
./gradlew -p samples/kmp-consumer build
```

`-Pkcoap.version` and `-Dmaven.repo.local` work as in the [JVM sample](../jvm-consumer/README.md#building-it), and
here too `dev.kcoap` comes from the local Maven repository only. `-Pkcoap.repository=<url>` names another one, whose user
and password are the Gradle properties `kcoapUsername` and `kcoapPassword`: the release workflow builds the sample from
GitHub Packages that way. After an update of Kotlin, `./gradlew -p
samples/kmp-consumer kotlinUpgradeYarnLock kotlinWasmUpgradeYarnLock` writes the npm packages that its plugin asks for
into `kotlin-js-store`.
