plugins {
    id("kcoap.kmp-library")
    id("kcoap.core")
}

kotlin {
    sourceSets {
        commonMain.dependencies {
            // The message model, the option codec and the message-security SPI that OSCORE implements; not the
            // endpoint stack, so OSCORE's API does not carry CoapEndpoint, CoapClient or CoapServer.
            api(project(":kcoap-coap-message"))
            api(project(":kcoap-cose"))
            api(project(":kcoap-crypto"))
            // Endpoint and LoggerFactory appear in the public API.
            api(project(":kcoap-transport"))
            api(project(":kcoap-common"))
            implementation(project(":kcoap-cbor"))
            implementation(libs.kotlinx.coroutines.core)
        }
        // The endpoint fuzzer and the proxy of kcoap-coap, here with OSCORE, and what kcoap-edhoc-oscore needs of it too.
        commonTest {
            kotlin.srcDirs(
                "../kcoap-coap/src/commonFuzz/kotlin", "../kcoap-coap/src/commonProxy/kotlin", "src/commonFuzz/kotlin",
            )
        }
        jvmTest { kotlin.srcDir("../kcoap-coap/src/jvmFuzz/kotlin") }
        commonTest.dependencies {
            // OscoreOverLinksTest, and in jvmTest the Q-Block end-to-end and stack interop tests, run OSCORE through
            // CoapClient and CoapServer.
            implementation(project(":kcoap-coap"))
            implementation(project(":kcoap-testkit"))
            implementation(project(":kcoap-crypto-default"))
        }
        jvmTest.dependencies {
            // The libcoap interop tests run OSCORE through the CoAP client and server over real UDP, TCP and
            // WebSockets.
            implementation(project(":kcoap-transport-ktor"))
            implementation(project(":kcoap-transport-ktor-websocket"))
            implementation(project(":kcoap-transport-ktor-websocket-server"))
            // The engine of the WebSocket listener, which the server module leaves to the application.
            implementation(libs.ktor.server.cio)
        }
    }
}

// FileSequenceNumberStoreTest compares the stores that are tested with the ones that applications copy.
tasks.named("jvmTest") {
    val sample = "../samples/android-consumer/app/src/main/kotlin/dev/kcoap/sample/android/FileSequenceNumberStore.kt"
    val native = "src/nativeTest/kotlin/dev/kcoap/oscore/PosixSequenceNumberStore.kt"
    inputs.files("README.md", sample, native).withPathSensitivity(PathSensitivity.RELATIVE)
}
