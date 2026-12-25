package dev.kcoap.oscore

import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlin.random.Random
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.convert
import kotlinx.cinterop.toKString
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import platform.posix.F_OK
import platform.posix.access
import platform.posix.getenv
import platform.posix.mkdir
import platform.posix.remove

/**
 * The durable store that kcoap-oscore's README gives for Kotlin/Native, on real files, as `FileSequenceNumberStoreTest`
 * tests the one for the JVM, and checks that the README has this one.
 */
@OptIn(ExperimentalForeignApi::class)
class PosixSequenceNumberStoreTest {
    private val directory =
        "${getenv("TMPDIR")?.toKString()?.trimEnd('/') ?: "/tmp"}/kcoap-sequence-numbers-${Random.nextLong().toULong()}"
    private val secret = ByteArray(16) { it.toByte() }
    private val all = (1..8).map { id ->
        SecurityContextParameters(secret, senderId = byteArrayOf(id.toByte()), recipientId = ByteArray(0))
    }

    @BeforeTest
    fun makeDirectory() = assertEquals(0, mkdir(directory, 0x1C0.convert())) // 0700

    @AfterTest
    fun deleteFiles() {
        for (each in all) remove(fileOf(each.name))
        remove(directory)
    }

    private fun fileOf(contextName: String) = "$directory/$contextName.seq"

    @Test
    fun aNewStoreOnTheSameDirectoryHasTheValues() = runBlocking {
        val (first, second) = all.map { it.name }
        val store = PosixSequenceNumberStore(directory)
        assertNull(store.load(first))
        store.store(first, SecurityContext.MAX_SEQUENCE_NUMBER + 1)
        store.store(first, 0) // shorter than the one before it
        store.store(second, SecurityContext.MAX_SEQUENCE_NUMBER + 1)

        val reopened = PosixSequenceNumberStore(directory)
        assertEquals(0, reopened.load(first))
        assertEquals(SecurityContext.MAX_SEQUENCE_NUMBER + 1, reopened.load(second))
        assertTrue(access("${fileOf(first)}.tmp", F_OK) != 0, "no temporary file stays")
    }

    @Test
    fun withoutItsDirectoryNoContextIsDerived() = runBlocking {
        val failure = assertFailsWith<OscoreException> {
            SecurityContext.derive(all[0], DefaultCryptoBackend(), PosixSequenceNumberStore("$directory/gone"))
        }
        assertTrue("No such file" in failure.cause?.message.orEmpty(), "${failure.cause}")
    }

    @Test
    fun aContextThatIsDerivedAgainGoesOnAboveItsLastNumbers() = runBlocking {
        val taken = List(2) {
            val store = PosixSequenceNumberStore(directory)
            all.map { each ->
                async {
                    val context = SecurityContext.derive(each, DefaultCryptoBackend(), store, persistInterval = 3)
                    List(20) { context.takeSequenceNumber() }
                }
            }.awaitAll()
        }
        taken[0].forEach { assertEquals((0L until 20).toList(), it) }
        taken[1].forEach { assertEquals((21L until 41).toList(), it) }
    }
}
