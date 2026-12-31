plugins {
    id("kcoap.kmp-library")
    id("kcoap.core")
}

kotlin {
    sourceSets {
        commonMain.dependencies {
            api(project(":kcoap-cbor"))
            api(project(":kcoap-crypto"))
            // CoseException extends KcoapException.
            api(project(":kcoap-common"))
        }
        commonTest.dependencies {
            implementation(project(":kcoap-testkit"))
            // The examples of COSE and CWT need real signatures, HMAC and AES.
            implementation(project(":kcoap-crypto-default"))
            // The ML-DSA messages of RFC 9964.
            implementation(project(":kcoap-crypto-pq"))
        }
    }
}
