plugins {
    id("kcoap.kmp-library")
    id("kcoap.core")
}

kotlin {
    sourceSets {
        commonMain.dependencies {
            api(project(":kcoap-common"))
            api(project(":kcoap-cbor"))
            api(project(":kcoap-cose"))
            api(project(":kcoap-crypto"))
        }
        commonTest {
            // The certificate builders of kcoap-crypto's tests, for handshakes with x5chain.
            kotlin.srcDir("../kcoap-crypto/src/testCertificates/kotlin")
            dependencies {
                implementation(project(":kcoap-testkit"))
                // The RFC 9529 traces need real X25519, Ed25519, P-256 and AES, suite -24 real ML-KEM and ML-DSA.
                implementation(project(":kcoap-crypto-default"))
                implementation(project(":kcoap-crypto-pq"))
            }
        }
        jvmTest.dependencies {
            // A second ML-KEM and ML-DSA for the post-quantum suites, on our side of the libedhoc interop too.
            implementation(project(":kcoap-crypto-bc"))
            // Expanded ML-DSA private keys, the encoding libedhoc (liboqs) imports.
            implementation(libs.bouncycastle.prov)
        }
    }
}
