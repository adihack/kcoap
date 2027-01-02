import java.util.Properties
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.plugin.mpp.NativeBuildType

plugins {
    alias(libs.plugins.kotlin.multiplatform)
}

// The kcoap version to use: -Pkcoap.version, as publishToMavenLocal was given it, or else the one in the
// repository's gradle.properties, which a plain publishToMavenLocal publishes. It is written once, for the BOM.
val kcoapVersion: String = providers.gradleProperty("kcoap.version").orElse(
    providers.fileContents(layout.settingsDirectory.file("../../gradle.properties")).asText.map { text ->
        Properties().apply { load(text.reader()) }.getProperty("kcoap.version")
    },
).get()

kotlin {
    // Every target kcoap has. Linux compiles all of them and runs jvm, js, wasmJs and linuxX64; a Mac compiles all of
    // them, runs macosArm64 and the iOS simulator besides, and can link the test program for an iPhone. Either can link
    // the one for ARM Linux, which scripts/linux-arm64-tests runs on an ARM machine: as a release, like an application.
    jvm {
        compilerOptions {
            jvmTarget = JvmTarget.JVM_17
            freeCompilerArgs.add("-Xjdk-release=17")
        }
    }
    js {
        // runTest ends a test that hangs after a minute. Mocha would do so after 2 s, which a busy machine may need.
        nodejs { testTask { useMocha { timeout = "2m" } } }
    }
    wasmJs { nodejs() }
    linuxX64()
    linuxArm64 { binaries.test(listOf(NativeBuildType.RELEASE)) }
    macosArm64()
    iosArm64()
    iosSimulatorArm64()

    applyDefaultHierarchyTemplate()

    sourceSets {
        commonMain.dependencies {
            implementation(project.dependencies.platform("dev.kcoap:kcoap-bom:$kcoapVersion"))
            implementation("dev.kcoap:kcoap-edhoc-oscore") // EDHOC and OSCORE over CoAP; brings the CoAP stack
            implementation("dev.kcoap:kcoap-crypto-default") // the platform's cryptography
            implementation("dev.kcoap:kcoap-transport-ktor-websocket") // WebSockets, on every target
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
            implementation("dev.kcoap:kcoap-testkit") // the network in memory
            implementation(libs.kotlinx.coroutines.test)
        }
        // The targets with sockets of their own: not js and wasmJs.
        val socketTest = create("socketTest") {
            dependsOn(commonTest.get())
            dependencies {
                implementation("dev.kcoap:kcoap-transport-ktor") // UDP and TCP
                implementation("dev.kcoap:kcoap-transport-ktor-websocket-server")
                implementation(libs.ktor.server.cio) // the server's engine, which the application chooses
            }
        }
        jvmTest { dependsOn(socketTest) }
        nativeTest { dependsOn(socketTest) }
    }
}

tasks.withType<Test>().configureEach {
    useJUnitPlatform()
}

// A test task that finds no test passes, and so would one whose tests a wrong source set hides: each target that ran
// has to have run the tour. Not linuxArm64, whose tests Gradle does not run: scripts/linux-arm64-tests checks those.
val testResults = layout.buildDirectory.dir("test-results")
val verifyTourRan = tasks.register("verifyTourRan") {
    group = LifecycleBasePlugin.VERIFICATION_GROUP
    description = "Fails when a target that this machine can run did not run the tour."
    val isMac = providers.systemProperty("os.name").map { it.startsWith("Mac") }
    val results = testResults
    mustRunAfter(tasks.named("allTests"))
    dependsOn(tasks.named("allTests"))
    doLast {
        val expected = listOf("jvmTest", "jsNodeTest", "wasmJsNodeTest") +
            if (isMac.get()) listOf("macosArm64Test", "iosSimulatorArm64Test") else listOf("linuxX64Test")
        val missing = expected.filter { target ->
            val reports = results.get().dir(target).asFileTree.matching { include("**/*.xml") }
            reports.none { "everyProtocolInMemory" in it.readText() }
        }
        if (missing.isNotEmpty()) throw GradleException("The tour did not run in: $missing")
        logger.lifecycle("The tour ran on kcoap's published artifacts in: $expected")
    }
}

tasks.named(LifecycleBasePlugin.CHECK_TASK_NAME) {
    dependsOn(verifyTourRan)
}
