plugins {
    id("kcoap.kmp-library")
    id("kcoap.core")
}

kotlin {
    sourceSets {
        commonMain.dependencies {
            api(project(":kcoap-edhoc"))
            api(project(":kcoap-oscore"))
            // CoapClient and CoapResource (kcoap-coap), CoapRequest and the message-security SPI
            // (kcoap-coap-message), CryptoBackend, Endpoint and LoggerFactory appear in the public API.
            api(project(":kcoap-coap"))
            api(project(":kcoap-coap-message"))
            api(project(":kcoap-crypto"))
            api(project(":kcoap-transport"))
            api(project(":kcoap-common"))
            implementation(project(":kcoap-cbor"))
            implementation(libs.kotlinx.coroutines.core)
        }
        // The endpoint fuzzer and the proxy of kcoap-coap, here with EDHOC and OSCORE.
        commonTest {
            kotlin.srcDirs(
                "../kcoap-coap/src/commonFuzz/kotlin",
                "../kcoap-coap/src/commonProxy/kotlin",
                "../kcoap-oscore/src/commonFuzz/kotlin",
                "../kcoap-crypto/src/testCertificates/kotlin",
            )
        }
        jvmTest { kotlin.srcDir("../kcoap-coap/src/jvmFuzz/kotlin") }
        commonTest.dependencies {
            implementation(project(":kcoap-crypto-default"))
            // ML-KEM and ML-DSA for suite -24, whose messages take several blocks.
            implementation(project(":kcoap-crypto-pq"))
            implementation(project(":kcoap-testkit"))
        }
        jvmTest.dependencies {
            // The browser-topology interop (WP-I1): a WebSocket client and a UDP device with libcoap's proxy between
            // them. Post-quantum EDHOC cannot cross that proxy yet (docs/adr/0009-browser-topology-interop.md).
            implementation(project(":kcoap-transport-ktor"))
            implementation(project(":kcoap-transport-ktor-websocket"))
            // ThrowsDeclarationsTest reads the lists of every module.
            implementation(project(":kcoap-transport-ktor-websocket-server"))
            implementation(project(":kcoap-crypto-keystore"))
            // docs/getting-started.md's post-quantum backend for the JVM, compiled by GettingStartedExamplesTest.
            implementation(project(":kcoap-crypto-bc"))
            // The metrics library of docs/operating.md's example, compiled by OperatingExamplesTest.
            implementation(libs.micrometer.core)
        }
    }
}

// ThrowsDeclarationsTest also reads the KDoc and the API dumps of every module.
tasks.named<Test>("jvmTest") {
    inputs.files(fileTree(rootDir) { include("kcoap-*/src/*Main/**/*.kt", "kcoap-*/api/*.api") })
        .withPropertyName("documentedApi")
        .withPathSensitivity(PathSensitivity.RELATIVE)
}
