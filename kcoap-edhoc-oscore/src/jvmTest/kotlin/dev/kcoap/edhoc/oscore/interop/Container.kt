package dev.kcoap.edhoc.oscore.interop

import java.io.File
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlin.test.fail
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import kotlinx.coroutines.delay
import org.junit.jupiter.api.Assumptions.assumeTrue

/**
 * A peer of a cross-test that runs in the background, in a container on the host network, so that it and kcoap reach
 * each other on 127.0.0.1. [close] removes it. Every docker command has a limit; one that passes it is killed with its
 * container, and the test fails with what it printed.
 */
internal class Container private constructor(private val name: String) : AutoCloseable {
    /** What the peer printed so far, standard error included. */
    fun logs(): String = execute(listOf("docker", "logs", name)).output

    /** Suspends until the peer printed [text], and fails when it did not within [limit]. */
    suspend fun awaitLog(text: String, limit: Duration = 30.seconds) {
        val start = TimeSource.Monotonic.markNow()
        while (true) {
            val logs = logs()
            if (text in logs) return
            if (start.elapsedNow() > limit) fail("The peer did not print '$text' within $limit, but:\n$logs")
            delay(100.milliseconds)
        }
    }

    /** This container once it printed the line "ready", as the servers in `interop/` do; closed when it does not. */
    suspend fun ready(): Container {
        try {
            awaitLog("ready\n")
        } catch (e: Throwable) {
            close()
            throw e
        }
        return this
    }

    override fun close() {
        execute(listOf("docker", "rm", "-f", name))
    }

    /** What a command printed on each stream; [exitCode] is its status. */
    class Result(val exitCode: Int, val stdout: String, val stderr: String) {
        val output: String get() = stdout + stderr
    }

    companion object {
        /** Skips the calling test unless Docker works and has [image]; `scripts/test images` builds them all. */
        fun assume(image: String) {
            val isAvailable = try {
                execute(listOf("docker", "image", "inspect", image)).exitCode == 0
            } catch (_: Exception) {
                false // no docker command
            }
            assumeTrue(isAvailable, "Docker with $image is needed for this interop test")
        }

        /** Starts [image] with [command] in the background; it sees [conf] as `/conf`. */
        fun start(image: String, conf: File, vararg command: String): Container {
            val name = newName()
            val run = listOf("docker", "run", "-d", "--rm", "--name", name) + onHost(conf) + image + command
            val result = execute(run, container = name)
            check(result.exitCode == 0) { "$image did not start: ${result.output}" }
            return Container(name)
        }

        /** Runs [image] with [command] to its end; it sees [conf] as `/conf`. */
        fun run(image: String, conf: File, vararg command: String, limit: Duration = 90.seconds): Result {
            val name = newName()
            val docker = listOf("docker", "run", "--rm", "--name", name) + onHost(conf)
            return execute(docker + image + command, limit, name)
        }

        /** A port of 127.0.0.1 that nobody uses now, for UDP or TCP. */
        fun freePort(): Int {
            val localhost = InetAddress.getByName("127.0.0.1")
            while (true) {
                val port = DatagramSocket(0, localhost).use { it.localPort }
                if (runCatching { ServerSocket(port, 1, localhost).close() }.isSuccess) return port
            }
        }

        private fun newName(): String = "kcoap-peer-${UUID.randomUUID()}"

        private fun onHost(conf: File): List<String> = listOf("--network", "host", "-v", "${conf.absolutePath}:/conf")

        /** Runs [command], which runs [container] if any, and fails when it does not end within [limit]. */
        private fun execute(command: List<String>, limit: Duration = 60.seconds, container: String? = null): Result {
            // To files: reading the process's streams would wait for its end, past any limit.
            val stdout = File.createTempFile("kcoap-peer", ".out")
            val stderr = File.createTempFile("kcoap-peer", ".err")
            try {
                val process = ProcessBuilder(command).redirectOutput(stdout).redirectError(stderr).start()
                try {
                    if (!process.waitFor(limit.inWholeMilliseconds, TimeUnit.MILLISECONDS)) {
                        val output = stdout.readText() + stderr.readText()
                        fail("'${command.joinToString(" ")}' did not end within $limit:\n$output")
                    }
                    return Result(process.exitValue(), stdout.readText(), stderr.readText())
                } finally {
                    // Past its limit, or the test itself was interrupted. Killing docker leaves the container running.
                    if (process.isAlive) {
                        process.destroyForcibly()
                        container?.let { execute(listOf("docker", "rm", "-f", it)) }
                    }
                }
            } finally {
                stdout.delete()
                stderr.delete()
            }
        }
    }
}
