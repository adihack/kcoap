plugins {
    id("kcoap.kmp-library")
}

kotlin {
    sourceSets {
        commonMain.dependencies {
            // CryptoBackend: the supertype, the constructor parameter, and PrivateKey, which a stored key extends. It brings
            // KcoapException of kcoap-common, which StoredKeyException extends.
            api(project(":kcoap-crypto"))
            // Dispatchers.IO for the calls into a store, which block, and await for WebCrypto's promises.
            implementation(libs.kotlinx.coroutines.core)
        }
        commonTest.dependencies {
            // The software backend the tests wrap, as an application does, and the other side of every signature.
            implementation(project(":kcoap-crypto-default"))
            // The conformance suites: the decorator hands everything else on as it is.
            implementation(project(":kcoap-crypto-testsuite"))
            // Handshakes whose long-term key is in a store.
            implementation(project(":kcoap-edhoc"))
        }
        jvmTest {
            // The certificate builders of kcoap-crypto's tests: a java.security.KeyStore has no key without a certificate.
            kotlin.srcDir("../kcoap-crypto/src/testCertificates/kotlin")
            dependencies {
                // ML-DSA keys behind JCA, on a JDK before 24.
                implementation(libs.bouncycastle.prov)
            }
        }
    }
}

// SoftHsmInteropTest: SoftHSM looks up its configuration in the environment of the process, which a test cannot change.
// The test writes the file, and the tokens beside it.
val softHsm = layout.buildDirectory.dir("softhsm")
tasks.named<Test>("jvmTest") {
    environment("SOFTHSM2_CONF", softHsm.get().file("softhsm2.conf").asFile.path)
}
