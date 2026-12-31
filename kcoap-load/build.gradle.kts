// Soak and benchmarks over real sockets on the JVM (docs/testing.md, "Load"; results in docs/performance.md). A
// program, not a library: unpublished, so it takes no tier plugin, has no ABI dump and no coverage floor, and the BOM
// leaves it out. It is a module of the build all the same, so a change of the API that breaks it fails to compile.
//
//   ./gradlew :kcoap-load:installDist            -> kcoap-load/build/install/kcoap-load/bin/kcoap-load soak --minutes=60
//   ./gradlew :kcoap-load:run --args="bench"     -> the same without the script, inside Gradle

import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("kcoap.unpublished")
    id("org.jetbrains.kotlin.jvm")
    application
}

dependencies {
    implementation(project(":kcoap-common"))
    implementation(project(":kcoap-coap"))
    implementation(project(":kcoap-coap-message"))
    implementation(project(":kcoap-cose"))
    implementation(project(":kcoap-crypto"))
    implementation(project(":kcoap-crypto-default"))
    implementation(project(":kcoap-edhoc"))
    implementation(project(":kcoap-edhoc-oscore"))
    implementation(project(":kcoap-oscore"))
    implementation(project(":kcoap-transport"))
    implementation(project(":kcoap-transport-ktor"))
    implementation(project(":kcoap-transport-ktor-websocket"))
    implementation(project(":kcoap-transport-ktor-websocket-server"))
    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.ktor.network)
    implementation(libs.ktor.client.core)
    implementation(libs.ktor.client.cio)
    implementation(libs.ktor.server.cio)
    testImplementation(kotlin("test"))
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_17
        freeCompilerArgs.add("-Xjdk-release=17")
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

application {
    mainClass = "dev.kcoap.load.MainKt"
    // The heap a leak has to show in. The start script takes JAVA_OPTS on top, for another one.
    applicationDefaultJvmArgs = listOf("-Xmx256m")
}

tasks.test { useJUnitPlatform() }
