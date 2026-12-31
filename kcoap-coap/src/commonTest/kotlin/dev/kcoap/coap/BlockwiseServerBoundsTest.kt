package dev.kcoap.coap

import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.DatagramEvent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/** The bounds of a Block1 upload, sent block by block: a client that keeps to the protocol never gets near them. */
class BlockwiseServerBoundsTest {
    private val bodies = mutableListOf<ByteArray>()

    private class Uploader(
        private val fixture: StackFixture,
        private val server: CoapServer,
        private val raw: InMemoryTransport,
    ) {
        private var messageIds = 0

        suspend fun send(number: Long, more: Boolean, payload: ByteArray): CoapMessage {
            val block = CoapMessage.request(CoapCode.PUT) {
                messageId = ++messageIds
                token = byteArrayOf(messageIds.toByte())
                options {
                    uriPath("upload")
                    block1(BlockOption(number, more, BlockOption.sizeExponentFor(BLOCK)))
                }
                this.payload = payload
            }
            raw.send(fixture.address(server.endpoint), UdpMessageCodec.encode(block))
            return UdpMessageCodec.decode((raw.receive() as DatagramEvent.Received).datagram)
        }
    }

    private suspend fun uploader(fixture: StackFixture, config: CoapServerConfig = CoapServerConfig()): Uploader {
        val server = fixture.server(config) {
            resource("upload") {
                put {
                    bodies += payload
                    CoapResponse.changed()
                }
            }
        }
        return Uploader(fixture, server, fixture.transport())
    }

    private fun block(value: Int, size: Int = BLOCK) = ByteArray(size) { value.toByte() }

    /** RFC 7959 §2.9.3: the limit is the largest body the server takes, so one of exactly that size is served. */
    @Test
    fun rfc7959Section2_9_3ABodyOfExactlyTheLimitIsTaken() = runTest {
        val uploads = uploader(StackFixture(this), CoapServerConfig(maxRequestBodySize = 2 * BLOCK))
        assertEquals(CoapCode.CONTINUE, uploads.send(0, more = true, block(1)).code)
        assertEquals(CoapCode.CHANGED, uploads.send(1, more = false, block(2)).code)
        assertContentEquals(block(1) + block(2), bodies.single())

        assertEquals(CoapCode.CONTINUE, uploads.send(0, more = true, block(1)).code)
        // Full, and the last block may still be empty.
        assertEquals(CoapCode.CONTINUE, uploads.send(1, more = true, block(2)).code)
        val tooLarge = uploads.send(2, more = false, block(3, size = 1))
        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, tooLarge.code)
        assertEquals(2L * BLOCK, tooLarge.options.size1)
        assertEquals(1, bodies.size)
    }

    /**
     * RFC 7959 §2.5: a block that was received before is a copy and changes nothing, but one that now claims to be the
     * last contradicts what came after it. The handler must not get a body whose end the client put elsewhere.
     */
    @Test
    fun rfc7959Section2_5AnEarlierBlockThatClaimsToBeTheLastEndsTheUpload() = runTest {
        val uploads = uploader(StackFixture(this))
        for (number in 0L..2L) {
            assertEquals(CoapCode.CONTINUE, uploads.send(number, more = true, block(number.toInt())).code)
        }
        assertEquals(CoapCode.CONTINUE, uploads.send(1, more = true, block(1)).code, "a copy")

        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, uploads.send(1, more = false, block(1)).code)
        val late = uploads.send(3, more = false, block(3, size = 1))
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, late.code, "it is over")
        assertEquals(emptyList(), bodies)
    }

    private companion object {
        const val BLOCK = 64
    }
}
