package dev.kcoap.coap

import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals

/**
 * An option of a DSL whose loss weakens security is write only (docs/code-style.md, "Types and data"). Inside the block
 * the builder is the innermost receiver, so `security = security` in a class with a property `security` reads and
 * writes the option itself, and the application's protection would be dropped without a word. The snippets go through
 * the Kotlin compiler that builds kcoap (kcoap-coap/build.gradle.kts), in a process of its own.
 */
class WriteOnlyOptionsTest {
    /** An application class with a property named like each option. */
    private val application = """
        class App(
            private val security: ClientMessageSecurity,
            private val access: AccessPolicy,
            private val freshness: RequestFreshness,
            private val payloadDumps: Boolean,
            private val proxy: CoapUri,
            private val mySecurity: ClientMessageSecurity,
        ) {
    """.trimIndent()

    private val mustNotCompile = listOf(
        "fun client() = CoapClientConfig { security = security }",
        "fun clientWithThis() = CoapClientConfig { this.security = security }",
        "fun clientBuilder() = CoapClientConfig.Builder().apply { security = security }.build()",
        "fun behindAProxy() = CoapClientConfig { proxy = proxy }",
        "fun ResourceBuilder.access() = resource(\"door\") { access = access }",
        "fun ResourceBuilder.freshness() = resource(\"door\") { freshness = freshness }",
        "fun logging() = KcoapLogging.configure { payloadDumps = payloadDumps }",
    )

    private val mustCompile = listOf(
        "fun qualified() = CoapClientConfig { security = this@App.security }",
        "fun otherName() = CoapClientConfig { security = mySecurity }",
        "fun parameter(security: ClientMessageSecurity) = CoapClientConfig { this.security = security }",
        "fun gateway() = CoapClientConfig { proxy = this@App.proxy }",
        "fun setter(builder: CoapClientConfig.Builder) { builder.security = security }",
        "fun ResourceBuilder.door() = resource(\"door\") { access = this@App.access; freshness = this@App.freshness }",
        "fun logs() = KcoapLogging.configure { payloadDumps = this@App.payloadDumps }",
    )

    @Test
    fun anOptionThatProtectsCannotBeAssignedToItself() {
        val packages = listOf("coap", "coap.client", "coap.security", "coap.server", "log")
        val imports = packages.map { "import dev.kcoap.$it.*" }
        val lines = imports + application.lines() + mustNotCompile + mustCompile + "}"

        val output = compile(lines.joinToString("\n"))

        val errors = Regex("""App\.kt:(\d+):\d+: error: (.*)""").findAll(output)
            .map { it.destructured }
            .associate { (line, message) -> lines[line.toInt() - 1] to message }
        assertEquals(mustNotCompile, errors.keys.toList(), output)
        errors.values.forEach { assertContains(it, "this@", message = "the message says how to write it") }
    }

    /** What the compiler prints for [source]; its exit code says no more than the errors in there. */
    private fun compile(source: String): String {
        val directory = Files.createTempDirectory("kcoap-write-only").toFile()
        try {
            val file = File(directory, "App.kt").apply { writeText(source) }
            val compiler = checkNotNull(System.getProperty("kcoap.kotlinCompiler")) { "build.gradle.kts sets it" }
            val process = ProcessBuilder(
                File(System.getProperty("java.home"), "bin/java").path, "-Xmx512m", "-cp", compiler,
                "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler", "-no-stdlib", "-no-reflect",
                "-cp", System.getProperty("java.class.path"), "-d", directory.path, file.path,
            ).redirectErrorStream(true).start()
            return process.inputStream.bufferedReader().readText().also { process.waitFor() }
        } finally {
            directory.deleteRecursively()
        }
    }
}
