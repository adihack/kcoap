package dev.kcoap.coap.codec

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.common.hexToBytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** The bounds of the codecs, each from both sides: the last value that is taken, and the first that is not. */
class CodecBoundsTest {
    /** Tokens of 9 bytes and more are format errors, also when the message has all the bytes it says. */
    @Test
    fun rfc7252Section3TokensHaveUpToEightBytes() {
        fun datagram(size: Int) = byteArrayOf((0x40 or size).toByte(), 0x01, 0x12, 0x34) + ByteArray(size) { 7 }
        fun frame(size: Int) = byteArrayOf(size.toByte(), 0x01) + ByteArray(size) { 7 }

        assertEquals(8, UdpMessageCodec.decode(datagram(8)).token.size)
        assertEquals(8, ReliableMessageCodec.Tcp.decode(frame(8)).token.size)
        assertEquals(8, ReliableMessageCodec.WebSocket.decode(frame(8)).token.size)
        for (size in 9..15) {
            assertFailsWith<CoapFormatException>("$size") { UdpMessageCodec.decode(datagram(size)) }
            assertFailsWith<CoapFormatException>("$size") { ReliableMessageCodec.Tcp.decode(frame(size)) }
            assertFailsWith<CoapFormatException>("$size") { ReliableMessageCodec.WebSocket.decode(frame(size)) }
            assertFailsWith<CoapFormatException>("$size") { ReliableStreamDecoder().feed(frame(size)) }
        }
    }

    /** An option number has 16 bits, whether one delta or the sum of several says it. */
    @Test
    fun rfc7252Section12_2OptionNumbersEndAt65535() {
        fun numbers(options: String) =
            UdpMessageCodec.decode(("40011234$options").hexToBytes()).options.map { it.number }

        // The delta 14 stands for 269 plus two bytes: 269 + 0xFEF2 = 65535.
        assertEquals(listOf(65_535), numbers("e0fef2"))
        assertEquals(listOf(65_535, 65_535), numbers("e0fef200"))
        assertFailsWith<CoapFormatException> { numbers("e0fef3") }
        assertFailsWith<CoapFormatException> { numbers("e0fef210") }
    }

    /** Max-Message-Size is the size of the largest message that is taken, header and token included. */
    @Test
    fun rfc8323Section5_3_1AMessageOfTheMaximumSizeIsTaken() {
        val message = CoapMessage.request(CoapCode.PUT) {
            token = byteArrayOf(1, 2)
            payload = ByteArray(300)
        }
        val frame = ReliableMessageCodec.Tcp.encode(message)
        val limit = frame.size.toLong()
        assertEquals(300, ReliableStreamDecoder(maxMessageSize = limit).feed(frame).single().payloadSize)
        assertFailsWith<CoapFormatException> { ReliableStreamDecoder(maxMessageSize = limit - 1).feed(frame) }
        // Refused by its header and token (6 bytes), before the rest arrives and has to be kept.
        assertFailsWith<CoapFormatException> {
            ReliableStreamDecoder(maxMessageSize = limit - 1).feed(frame.copyOf(6))
        }
    }
}
