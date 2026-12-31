package dev.kcoap.edhoc

import java.lang.management.ManagementFactory
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * A message_1 comes from anyone, up to the size of a CoAP body, and an error message from whoever answers. What one
 * that is refused makes this side allocate must not grow with it.
 */
class MessageAllocationTest {
    /** Hostile content for one field: 32 arrays that each claim the rest of the message, or one of a million items. */
    private val hostile = mapOf("nested" to nested(), "tiny items" to array(MEGABYTE - 5) + ByteArray(MEGABYTE - 5))

    @Test
    fun refusedMessage1CostsNothingLikeItsSize() {
        val gX = byteArrayOf(0x58, 32) + ByteArray(32)
        val prefixes = mapOf(
            "METHOD" to byteArrayOf(),
            "SUITES_I" to byteArrayOf(0),
            "G_X" to byteArrayOf(0, 0),
            "C_I" to byteArrayOf(0, 0) + gX,
            "EAD_1" to byteArrayOf(0, 0) + gX + byteArrayOf(0),
        )
        for ((field, prefix) in prefixes) {
            for ((kind, content) in hostile) {
                assertSmall("$field, $kind", prefix + content) { Message1.decode(it) }
            }
        }
        val padding = byteArrayOf(0, 0) + gX + byteArrayOf(0) + ByteArray(MEGABYTE)
        assertSmall("a million EAD items", padding, limit = 4 * SMALL) { Message1.decode(it) }
    }

    @Test
    fun refusedRepliesCostNothingLikeTheirSize() {
        for ((kind, content) in hostile) {
            assertSmall("message_2, $kind", content) { SingleByteStringMessage.decode(it, "message_2") }
            assertSmall("an error message, $kind", byteArrayOf(1) + content) { EdhocError.decode(it) }
        }
    }

    private fun assertSmall(name: String, message: ByteArray, limit: Int = SMALL, decode: (ByteArray) -> Unit) {
        val threads = ManagementFactory.getThreadMXBean() as com.sun.management.ThreadMXBean
        val thread = Thread.currentThread().id
        // The least of a few runs: the coverage agent's probes allocate until the code under test is compiled.
        val allocated = (1..5).minOf {
            val before = threads.getThreadAllocatedBytes(thread)
            assertFailsWith<EdhocException>(name) { decode(message) }
            threads.getThreadAllocatedBytes(thread) - before
        }
        assertTrue(allocated < limit, "$name allocated $allocated bytes")
    }

    private fun nested(): ByteArray {
        val content = ByteArray(MEGABYTE)
        for (level in 0 until 32) array(MEGABYTE - 5 * (level + 1)).copyInto(content, level * 5)
        return content
    }

    /** The head of an array of [count] items. */
    private fun array(count: Int): ByteArray =
        byteArrayOf(0x9A.toByte()) + ByteArray(4) { (count ushr (24 - 8 * it)).toByte() }

    private companion object {
        const val MEGABYTE = 1 shl 20

        /** Room for the reader and an exception with its stack trace. */
        const val SMALL = 64 * 1024
    }
}
