import java.util.Properties
import java.util.zip.ZipFile

// An app that runs kcoap's own tests on an Android device or emulator: the compiled jvm and common tests of the
// repository's modules (jvmTestJar), the Android-only tests in src/main, and a small instrumentation that runs them on
// JUnit 5. kcoap itself comes from the local Maven repository, as in :app. `scripts/test android` builds and runs it.
plugins {
    alias(libs.plugins.android.application)
}

val kcoapVersion: String = providers.gradleProperty("kcoap.version").orElse(
    providers.fileContents(layout.settingsDirectory.file("../../gradle.properties")).asText.map { text ->
        Properties().apply { load(text.reader()) }.getProperty("kcoap.version")
    },
).get()

/** Every module that has a jvm artifact and is published. */
val kcoapModules = listOf(
    "kcoap-common", "kcoap-crypto", "kcoap-crypto-default", "kcoap-crypto-bc", "kcoap-crypto-pq",
    "kcoap-crypto-keystore", "kcoap-crypto-testsuite", "kcoap-cbor", "kcoap-cose", "kcoap-transport", "kcoap-testkit",
    "kcoap-transport-ktor", "kcoap-transport-ktor-websocket", "kcoap-transport-ktor-websocket-server",
    "kcoap-coap-message", "kcoap-coap", "kcoap-oscore", "kcoap-edhoc", "kcoap-edhoc-oscore",
)
val kcoapTestJars = files(
    kcoapModules.map { layout.settingsDirectory.file("../../$it/build/libs/$it-$kcoapVersion-tests.jar") },
)

android {
    namespace = "dev.kcoap.devicetests"
    // okhttp-android, which ktor's OkHttp engine brings, asks for 37 or later.
    compileSdk = 37

    defaultConfig {
        applicationId = "dev.kcoap.devicetests"
        minSdk = libs.versions.android.minSdk.get().toInt()
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        // The libraries' licence texts and module descriptors, of which several jars have one under the same name.
        resources.excludes +=
            setOf("META-INF/*.md", "META-INF/*.txt", "META-INF/INDEX.LIST", "META-INF/versions/9/OSGI-INF/**")
    }
}

/** All tests in one jar. Helpers that several modules compile, such as those of the fuzz tests, are in it once. */
val mergeTestJars = tasks.register<Jar>("mergeTestJars") {
    archiveBaseName = "kcoap-tests"
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    from(kcoapTestJars.map { zipTree(it) })
    exclude("META-INF/**")
    val jars = kcoapTestJars
    doFirst {
        val missing = jars.filter { !it.exists() }
        if (!missing.isEmpty) {
            val names = missing.joinToString { it.name }
            throw GradleException("Run ./gradlew jvmTestJar in the repository's root first. Missing: $names")
        }
        val classes = jars.flatMap { jar -> ZipFile(jar).use { zip -> zip.entries().toList().map { it.name } } }
            .filter { it.endsWith("Test.class") }
        val twice = classes.groupingBy { it }.eachCount().filterValues { it > 1 }.keys
        if (twice.isNotEmpty()) {
            throw GradleException("Two modules have these test classes, and only one of each would run: $twice")
        }
    }
}

/**
 * Writes what the app needs beside code: the names of the test classes, which JUnit cannot find in a DEX file, and a
 * certificate authority made for this build with a server certificate from it, for the app's network security
 * configuration, which takes its trust anchors from the app's resources only.
 */
abstract class PrepareDeviceTests : DefaultTask() {
    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val testJar: RegularFileProperty

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val ownTests: ConfigurableFileCollection

    @get:Internal
    abstract val keytool: Property<String>

    @get:OutputDirectory
    abstract val assets: DirectoryProperty

    @get:OutputDirectory
    abstract val resources: DirectoryProperty

    @TaskAction
    fun prepare() {
        val classes = ZipFile(testJar.get().asFile).use { zip ->
            zip.entries().asSequence().map { it.name }.filter { it.endsWith("Test.class") && '$' !in it }.toList()
        }.map { it.removeSuffix(".class").replace('/', '.') }
            // They need Docker (InteropTests.kt), and the long fuzz runs a property of the build.
            .filter { "Interop" !in it && ".interop." !in it && !it.endsWith(".LongFuzzTest") }
        val own = ownTests.map { "dev.kcoap.devicetests.${it.nameWithoutExtension}" }
        assets.file("tests.txt").get().asFile.writeText((classes + own).sorted().joinToString("\n", postfix = "\n"))
        certificates()
    }

    private fun certificates() {
        val work = temporaryDir.apply { deleteRecursively() }.apply { mkdirs() }
        val validity = arrayOf("-startdate", "-2d", "-validity", "3650")
        keytool(
            work, "-genkeypair", "-alias", "ca", "-keyalg", "EC", "-groupname", "secp256r1",
            "-dname", "CN=kcoap device test CA",
            "-ext", "bc:critical=ca:true", "-ext", "ku:critical=keyCertSign", *validity,
        )
        keytool(
            work, "-genkeypair", "-alias", "server", "-keyalg", "EC", "-groupname", "secp256r1",
            "-dname", "CN=server", *validity,
        )
        keytool(work, "-certreq", "-alias", "server", "-file", "server.csr")
        keytool(
            work, "-gencert", "-alias", "ca", "-infile", "server.csr", "-outfile", "server.crt",
            "-ext", "eku=serverAuth", "-ext", "san=dns:localhost,dns:ip6-localhost,ip:127.0.0.1", *validity,
        )
        keytool(work, "-importcert", "-noprompt", "-alias", "server", "-file", "server.crt")
        keytool(work, "-exportcert", "-rfc", "-alias", "ca", "-file", "ca.pem")
        keytool(work, "-delete", "-alias", "ca")
        val raw = resources.dir("raw").get().asFile.apply { mkdirs() }
        work.resolve("ca.pem").copyTo(raw.resolve("device_test_ca.pem"), overwrite = true)
        work.resolve("keys.p12").copyTo(assets.file("server.p12").get().asFile, overwrite = true)
    }

    /** With the older encryption of key stores: Android reads the newer one, which keytool prefers, from API level 31 on. */
    private fun keytool(work: File, vararg arguments: String) {
        val store = arrayOf("-keystore", "keys.p12", "-storetype", "PKCS12", "-storepass", "device-tests")
        val command = listOf(keytool.get(), "-J-Dkeystore.pkcs12.legacy", *arguments, *store)
        val process = ProcessBuilder(command).directory(work).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().readText()
        if (process.waitFor() != 0) throw GradleException("keytool ${arguments[0]} failed: $output")
    }
}

val prepareDeviceTests = tasks.register<PrepareDeviceTests>("prepareDeviceTests") {
    testJar.set(mergeTestJars.flatMap { it.archiveFile })
    ownTests.from(fileTree("src/main/kotlin") { include("**/*Test.kt") })
    keytool.set(File(System.getProperty("java.home"), "bin/keytool").path)
}

androidComponents {
    // There is nothing to release, and R8 would have to be told to leave every test alone.
    beforeVariants(selector().withBuildType("release")) { it.enable = false }
    onVariants {
        it.sources.assets?.addGeneratedSourceDirectory(prepareDeviceTests, PrepareDeviceTests::assets)
        it.sources.res?.addGeneratedSourceDirectory(prepareDeviceTests, PrepareDeviceTests::resources)
    }
}

dependencies {
    implementation(platform("dev.kcoap:kcoap-bom:$kcoapVersion"))
    kcoapModules.forEach { implementation("dev.kcoap:$it") }
    implementation(files(mergeTestJars))

    // What the tests use beside kcoap (the jvmTest dependencies of the modules), without Conscrypt, which is Android's own.
    implementation(libs.kotlin.test.junit5)
    implementation(libs.junit.jupiter.engine)
    implementation(libs.junit.platform.launcher)
    implementation(libs.kotlinx.coroutines.test)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.cryptography.core)
    implementation(libs.cryptography.provider.jdk)
    implementation(libs.bouncycastle.prov)
    implementation(libs.ktor.network)
    implementation(libs.ktor.client.core)
    implementation(libs.ktor.client.cio)
    implementation(libs.ktor.client.okhttp)
    implementation(libs.ktor.server.core)
    implementation(libs.ktor.server.cio)
    implementation(libs.ktor.server.websockets)
}
