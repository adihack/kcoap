package dev.kcoap.edhoc.oscore

import dev.kcoap.edhoc.EdhocException
import java.lang.management.ManagementFactory
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** [EdhocOverCoap.parseRequest] is public, so it is bounded without the limit [EdhocServer] puts before it. */
class RequestAllocationTest {
    /** An array of a million items where the connection identifier belongs: named by its type, never built. */
    @Test
    fun aLargePrefixThatIsNoConnectionIdentifierIsNotBuilt() {
        val payload = byteArrayOf(0x9A.toByte(), 0, 0x10, 0, 0) + ByteArray(1 shl 20)
        val threads = ManagementFactory.getThreadMXBean() as com.sun.management.ThreadMXBean
        val thread = Thread.currentThread().id
        // The least of a few runs: the coverage agent's probes allocate until the code under test is compiled.
        val allocated = (1..5).minOf {
            val before = threads.getThreadAllocatedBytes(thread)
            assertFailsWith<EdhocException> { EdhocOverCoap.parseRequest(payload) }
            threads.getThreadAllocatedBytes(thread) - before
        }
        assertTrue(allocated < 64 * 1024, "allocated $allocated bytes")
    }
}
