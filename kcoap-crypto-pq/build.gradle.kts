plugins {
    id("kcoap.kmp-library")
    id("kcoap.core")
}

kotlin {
    sourceSets {
        commonMain.dependencies {
            // CryptoBackend: the supertype and the classical constructor parameter. The application chooses
            // the classical backend, so this module does not depend on kcoap-crypto-default.
            api(project(":kcoap-crypto"))
            // wipe and constantTimeEquals.
            implementation(project(":kcoap-common"))
        }
        commonTest.dependencies {
            // The classical backend the tests wrap, as an application does.
            implementation(project(":kcoap-crypto-default"))
            // The conformance suites: the capability contract, and the vectors of NIST and Wycheproof.
            implementation(project(":kcoap-crypto-testsuite"))
            // Stress.run, for one backend on many threads.
            implementation(project(":kcoap-testkit"))
        }
        jvmTest.dependencies {
            // An independent ML-KEM and ML-DSA for differential tests, behind the same CryptoBackend, and its library
            // for what that does not offer: the expanded private keys.
            implementation(project(":kcoap-crypto-bc"))
            implementation(libs.bouncycastle.prov)
        }
    }
}

// The conformance suite prints a capability report on every target (kcoap-crypto-testsuite). Its lines go to
// the build log, so a CI log shows what the backend runs on each platform.
// The report reaches the log only while the tests run, and it depends on the platform's cryptography, which
// Gradle cannot see as an input. So the test tasks are never restored from the build cache (which CI's
// setup-gradle brings from main) nor skipped as up to date: every build that asks for them runs them on its own
// machine and logs that machine's report.
tasks.withType<AbstractTestTask>().configureEach {
    outputs.cacheIf("the capability report must reach the build log") { false }
    outputs.upToDateWhen { false }
    val target = name
    val log = logger
    addTestOutputListener { _, output ->
        output.message.lineSequence()
            .filter { it.startsWith("kcoap-crypto capabilities") }
            .forEach { log.lifecycle("[$target] $it") }
    }
}
