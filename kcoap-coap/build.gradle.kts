plugins {
    id("kcoap.kmp-library")
    id("kcoap.core")
}

kotlin {
    sourceSets {
        commonMain.dependencies {
            // The message model, codecs and message-security SPI appear throughout the public API.
            api(project(":kcoap-coap-message"))
            api(project(":kcoap-common"))
            api(project(":kcoap-transport"))
            api(libs.kotlinx.coroutines.core)
        }
        commonTest {
            // The endpoint fuzzer, and a proxy without message security: kcoap-oscore and kcoap-edhoc-oscore compile
            // both into their tests as well.
            kotlin.srcDirs("src/commonFuzz/kotlin", "src/commonProxy/kotlin")
            dependencies {
                implementation(project(":kcoap-testkit"))
            }
        }
        jvmTest { kotlin.srcDir("src/jvmFuzz/kotlin") }
        jvmTest.dependencies {
            // The Content-Format 272 codec is checked against kcoap-cbor here only: with kcoap-cbor on the common
            // test classpath, Kotlin/Wasm 2.4.21 emitted an invalid module (ConcurrencyStressTest). 2.5.0 does not.
            implementation(project(":kcoap-cbor"))
            // The libcoap interop tests talk to coap-server and coap-client over real UDP, TCP and
            // WebSocket sockets.
            implementation(project(":kcoap-transport-ktor"))
            implementation(project(":kcoap-transport-ktor-websocket"))
            implementation(project(":kcoap-transport-ktor-websocket-server"))
            // The engine of the WebSocket listener, which the server module leaves to the application.
            implementation(libs.ktor.server.cio)
            // A WebSocket client whose TLS trusts the coaps+ws interop server's throwaway certificate authority.
            implementation(libs.ktor.client.cio)
        }
    }
}

tasks.withType<Test>().configureEach {
    // -Pkcoap.soak=true makes the interop soaks (L9 and the K soak) run 20 times instead of 3: the nightly soak
    // of docs/testing.md.
    systemProperty("kcoap.soak", providers.gradleProperty("kcoap.soak").orElse("false").get())
    // The compiler that builds kcoap, for WriteOnlyOptionsTest: snippets that must not compile.
    val kotlinCompiler: FileCollection = configurations.getByName("kotlinCompilerClasspath")
    inputs.files(kotlinCompiler).withNormalizer(ClasspathNormalizer::class).withPropertyName("kotlinCompiler")
    jvmArgumentProviders += CommandLineArgumentProvider { listOf("-Dkcoap.kotlinCompiler=${kotlinCompiler.asPath}") }
}
