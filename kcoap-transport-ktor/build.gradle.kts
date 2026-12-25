plugins {
    id("kcoap.kmp-jvm-native-library")
}

kotlin {
    sourceSets {
        commonMain.dependencies {
            // DnsEndpointResolver is one of the client's resolvers, and a host the connectors cannot resolve fails as
            // the client's own lookup does (CoapException).
            api(project(":kcoap-coap"))
            api(project(":kcoap-transport"))
            api(libs.kotlinx.coroutines.core)
            // LoggerFactory and ktor's SelectorManager appear in the public bind() and constructors.
            api(project(":kcoap-common"))
            api(libs.ktor.network)
        }
        // CioWebSocketNameCheckTest pins how ktor's CIO client, on ktor-network-tls, checks names: why the WebSocket
        // connector's default client serves no coaps+ws on the JVM.
        jvmTest.dependencies {
            implementation(project(":kcoap-transport-ktor-websocket"))
            implementation(libs.ktor.client.core)
            implementation(libs.ktor.client.cio)
            // Android's TLS provider, in the tests only: the jvm jar runs on it there (AndroidTls).
            implementation(libs.conscrypt)
        }
        // TLS is the platform's own on the JVM (JSSE, ADR 0018). NativeTlsUnavailableTest pins that ktor-network-tls has
        // none on the native targets, so its arrival there is noticed.
        nativeTest.dependencies {
            implementation(libs.ktor.network.tls)
        }
    }
}
