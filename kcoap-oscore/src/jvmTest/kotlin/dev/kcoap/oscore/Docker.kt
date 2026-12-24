package dev.kcoap.oscore

import java.io.File
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlin.test.fail
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import org.junit.jupiter.api.Assumptions.assumeTrue

/**
 * libcoap's `coap-server` and `coap-client` for this module's cross-tests, in containers on the host network that see
 * a directory of configuration files as `/conf`.
 *
 * Every command has a limit. One that passes it is killed, its container is removed and the test fails with what it
 * printed: a `coap-client` that hangs neither holds up the suite nor goes on sending into the tests after it.
 */
internal object Docker {
    /** The image to run; `KCOAP_LIBCOAP_IMAGE` selects another libcoap build. */
    val LIBCOAP_IMAGE: String = System.getenv("KCOAP_LIBCOAP_IMAGE") ?: "kcoap/libcoap:v4.3.5b"

    /** Skips the calling test unless Docker works and has [LIBCOAP_IMAGE]. */
    fun assumeLibcoap() {
        val isAvailable = try {
            execute(listOf("docker", "image", "inspect", LIBCOAP_IMAGE)).exitCode == 0
        } catch (_: Exception) {
            false // no docker command
        }
        assumeTrue(isAvailable, "Docker with $LIBCOAP_IMAGE is needed for libcoap interop")
    }

    /** Starts [command] in the background and returns its container, for [logs] and [remove]. */
    fun server(conf: File, vararg command: String): String {
        val container = newContainer()
        val run = listOf("docker", "run", "-d", "--rm", "--name", container) + onHost(conf, isReadOnly = true) + command
        val result = execute(run, container = container)
        check(result.exitCode == 0) { "${command.first()} did not start: ${result.output}" }
        return container
    }

    /** Runs [command] to its end and returns what it printed, standard error included, whatever its exit status. */
    fun client(conf: File, vararg command: String, limit: Duration = 90.seconds): String {
        val container = newContainer()
        val run = listOf("docker", "run", "--rm", "--name", container) + onHost(conf, isReadOnly = false) + command
        return execute(run, limit, container).output
    }

    /** What [container] logged so far. */
    fun logs(container: String): String = execute(listOf("docker", "logs", container)).output

    /** Whether [container] is there, running or not. */
    fun exists(container: String): Boolean = execute(listOf("docker", "container", "inspect", container)).exitCode == 0

    /** Stops and removes [container], if it is still there. */
    fun remove(container: String) {
        execute(listOf("docker", "rm", "-f", container))
    }

    private fun newContainer(): String = "kcoap-oscore-${UUID.randomUUID()}"

    private fun onHost(conf: File, isReadOnly: Boolean): List<String> =
        listOf("--network", "host", "-v", "${conf.absolutePath}:/conf" + if (isReadOnly) ":ro" else "", LIBCOAP_IMAGE)

    private class Result(val exitCode: Int, val output: String)

    /** Runs [command], which runs [container] if any, and fails when it does not end within [limit]. */
    private fun execute(command: List<String>, limit: Duration = 60.seconds, container: String? = null): Result {
        // To a file: reading the process's stream would wait for its end, past any limit.
        val output = File.createTempFile("kcoap-docker", ".log")
        try {
            val process = ProcessBuilder(command).redirectErrorStream(true).redirectOutput(output).start()
            try {
                if (!process.waitFor(limit.inWholeMilliseconds, TimeUnit.MILLISECONDS)) {
                    fail("'${command.joinToString(" ")}' did not end within $limit. It printed:\n${output.readText()}")
                }
                return Result(process.exitValue(), output.readText())
            } finally {
                // Past its limit, or the test itself was interrupted. Killing docker leaves the container running.
                if (process.isAlive) {
                    process.destroyForcibly()
                    container?.let(::remove)
                }
            }
        } finally {
            output.delete()
        }
    }
}
