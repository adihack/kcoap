package dev.kcoap.oscore

import java.io.File
import java.nio.file.Files
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

/** [Docker], which the libcoap cross-tests of this module run on, in the ways a container can go wrong. */
class DockerInteropTest {
    private val conf: File = Files.createTempDirectory("kcoap-docker").toFile()

    @BeforeTest
    fun needsDocker() = Docker.assumeLibcoap()

    @AfterTest
    fun cleanUp() {
        conf.deleteRecursively()
    }

    @Test
    fun aClientThatHangsFailsWithWhatItPrintedAndLeavesNoContainer() {
        val start = TimeSource.Monotonic.markNow()
        val failure = assertFailsWith<AssertionError> {
            Docker.client(conf, "sh", "-c", "echo said; sleep 600", limit = 10.seconds)
        }
        assertTrue(start.elapsedNow() < 1.minutes, "it waited ${start.elapsedNow()}")
        val message = failure.message.orEmpty()
        assertTrue("did not end within 10s" in message && "\nsaid\n" in message, message)
        val container = Regex("--name (\\S+)").find(message)?.groupValues?.get(1) ?: error("no container in: $message")
        assertEquals(false, Docker.exists(container), "$container is still there")
    }

    @Test
    fun whatAClientPrintsOnBothStreamsIsItsResultWhateverItsExitStatus() {
        assertEquals("out\nerr\n", Docker.client(conf, "sh", "-c", "echo out; sleep 0.2; echo err >&2; exit 3"))
    }

    @Test
    fun aServerThatDoesNotStartFails() {
        val failure = assertFailsWith<IllegalStateException> { Docker.server(conf, "no-such-command") }
        assertTrue("no-such-command" in failure.message.orEmpty(), failure.message)
    }

    @Test
    fun aServerRunsUntilItIsRemoved() {
        val container = Docker.server(conf, "sh", "-c", "echo up; sleep 600")
        try {
            assertEquals(true, Docker.exists(container))
        } finally {
            Docker.remove(container)
        }
        assertEquals(false, Docker.exists(container))
    }
}
