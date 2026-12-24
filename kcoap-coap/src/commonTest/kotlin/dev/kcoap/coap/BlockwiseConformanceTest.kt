package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.testkit.LinkConditions
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/** The rules of RFC 7959 that a peer may break or a client may leave out. */
class BlockwiseConformanceTest {
    private fun block(number: Long, more: Boolean, payload: ByteArray, exponent: Int = 2, etag: Byte = 1) = CoapMessage.build {
        code = CoapCode.CONTENT
        options {
            etag(byteArrayOf(etag))
            block2(BlockOption(number, more, exponent))
        }
        this.payload = payload
    }

    private fun StackFixture.requests(): List<CoapMessage> = traffic.mapNotNull { it.message }.filter { it.isRequest }

    private fun numbered(size: Int, block: Int = 64) = ByteArray(size) { ('0' + it / block).code.toByte() }

    // ---------------------------------------------------------------- blocks that do not fill their size

    /** The failure of a download whose first block is [head] and whose follow-ups are [next], and how many requests it took. */
    private suspend fun TestScope.broken(head: CoapMessage, next: (CoapMessage) -> CoapMessage): Int {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        fixture.network.conditions = LinkConditions(latency = 10.milliseconds)
        fixture.scripted(transport) { request -> if (request.options.block2 == null) head else next(request) }
        val client = fixture.client(CoapClientConfig { requestTimeout = 5.seconds })

        val error = assertFailsWith<CoapException> { client.get(transport.uri()) }
        assertEquals(CoapException.Reason.BLOCKWISE_FAILED, error.reason, error.message)
        return fixture.requests().size
    }

    @Test
    fun rfc7959Section2_3ABlockWithMoreMustFillItsSize() = runTest {
        for (size in listOf(0, 10, 65)) {
            assertEquals(1, broken(block(0, true, ByteArray(size))) { block(1, false, ByteArray(1)) }, "a first block of $size bytes")
            val requests = broken(block(0, true, ByteArray(64))) { block(it.options.block2!!.number, true, ByteArray(size)) }
            assertEquals(2, requests, "a later block of $size bytes")
        }
    }

    @Test
    fun rfc8323Section6ABertBlockWithMoreIsAMultipleOf1024AndNotEmpty() = runTest {
        for (size in listOf(0, 1000)) {
            assertEquals(1, broken(block(0, true, ByteArray(size), exponent = 7)) { block(1, false, ByteArray(1)) }, "$size bytes")
        }
    }

    @Test
    fun rfc7959Section2_6ANotificationWithAnEmptyBlockEndsTheObservation() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        fixture.scripted(transport) { block(it.options.block2?.number ?: 0, true, ByteArray(0)).toBuilder().options { observe(1) }.build() }
        val client = fixture.client(CoapClientConfig { requestTimeout = 5.seconds })

        val error = assertFailsWith<CoapException> { client.observe(transport.uri()).collect {} }
        assertEquals(CoapException.Reason.BLOCKWISE_FAILED, error.reason)
        assertTrue(fixture.requests().size <= 2, "the registration and its deregistration: ${fixture.requests()}")
    }

    @Test
    fun anEmptyLastBlockEndsTheBody() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        fixture.scripted(transport) { if (it.options.block2 == null) block(0, true, numbered(64)) else block(1, false, ByteArray(0)) }
        assertContentEquals(numbered(64), fixture.client().get(transport.uri()).payload)
    }
}
