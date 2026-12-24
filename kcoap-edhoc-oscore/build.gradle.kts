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
        // The endpoint fuzzer of kcoap-coap, here with EDHOC and OSCORE in front.
        commonTest {
            kotlin.srcDirs("../kcoap-coap/src/commonFuzz/kotlin", "../kcoap-oscore/src/commonFuzz/kotlin")
        }
        jvmTest { kotlin.srcDir("../kcoap-coap/src/jvmFuzz/kotlin") }
        commonTest.dependencies {
            implementation(project(":kcoap-crypto-default"))
            implementation(project(":kcoap-testkit"))
        }
        jvmTest.dependencies {
            // The browser-topology interop (WP-I1): a WebSocket client and a UDP device with libcoap's proxy between
            // them. Post-quantum EDHOC cannot cross that proxy yet (docs/adr/0009-browser-topology-interop.md).
            implementation(project(":kcoap-transport-ktor"))
            implementation(project(":kcoap-transport-ktor-websocket"))
            // docs/getting-started.md's post-quantum backend, compiled by GettingStartedExamplesTest.
            implementation(project(":kcoap-crypto-bc"))
        }
    }
}

tasks.withType<Test>().configureEach {
    // -Pkcoap.fuzz=<rounds> makes LongFuzzTest run, -Pkcoap.fuzz.seed=<seed> from that seed on (docs/testing.md).
    listOf("kcoap.fuzz", "kcoap.fuzz.seed").forEach { name -> providers.gradleProperty(name).orNull?.let { systemProperty(name, it) } }
}
