plugins {
    id("kcoap.kmp-library")
    id("kcoap.core")
}

kotlin {
    sourceSets {
        commonMain.dependencies {
            // CertificateFormatException extends KcoapException.
            api(project(":kcoap-common"))
        }
        commonTest {
            // The certificate builders, which kcoap-edhoc compiles into its tests as well.
            kotlin.srcDir("src/testCertificates/kotlin")
            dependencies {
                // ByteMutator for fuzzing the DER parsers with peer input.
                implementation(project(":kcoap-testkit"))
                // Real signatures under the certificate chains of X509PathValidator.
                implementation(project(":kcoap-crypto-default"))
            }
        }
        jvmTest.dependencies {
            // Independent SHAKE256, KMAC256 and SEC1 point decompression for differential tests.
            implementation(libs.bouncycastle.prov)
            // ML-DSA signatures under certificate chains, on a JDK before 24.
            implementation(project(":kcoap-crypto-bc"))
        }
    }
}
