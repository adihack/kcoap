// Tier UNIVERSAL: every kcoap module that runs on all platforms, that is the core modules and the
// adapters whose library builds for every target (docs/target-architecture.md §2.1).
//
// Targets:
//  - jvm: server-side JVM and Android. The protocol code is pure Kotlin and the default crypto backend
//    goes through JCA, so a separate Android target is not needed yet.
//  - iosArm64 / iosSimulatorArm64: iPhone apps, through the app's own Kotlin framework; a prebuilt
//    XCFramework for Swift-only apps comes from a facade module (roadmap E4, docs/adr/0016).
//  - macosArm64: lets CI run native tests on a macOS host without booting a simulator.
//  - linuxX64 / linuxArm64: Linux gateways, from servers to a Raspberry Pi with a 64-bit system. linuxX64 runs the
//    common tests as native code on Linux CI, and so does linuxArm64 on CI's ARM machine: Kotlin has no compiler for
//    ARM Linux, so its test programs are linked elsewhere (scripts/test linux-arm64).
//  - js / wasmJs: browsers and Node.js, with WebCrypto under the default crypto backend.
//
// The module is published, with ABI dumps of its public API, unless kcoap.unpublished comes first.
// Core modules also apply kcoap.core, which keeps their main code in commonMain.

plugins {
    id("org.jetbrains.kotlin.multiplatform")
    id("org.jetbrains.kotlinx.kover")
}

configureKcoapLibrary(KcoapTargets.UNIVERSAL)
