package dev.kcoap.coap.stack

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.codec.ReliableMessageCodec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** How large a message may be, and what message security changes about it (RFC 8323 §5.3.1, RFC 3610 §2). */
class MessageLimitsTest {
    private val reserve = 64

    private fun limits(maxMessageSize: Int) =
        MessageLimits(maxMessageSize, ReliableMessageCodec.Tcp, allowsBert = true, isReliable = true)

    private fun message(payloadSize: Int): CoapMessage = CoapMessage.build {
        code = CoapCode.PUT
        options { uriPath("a") }
        payload = ByteArray(payloadSize)
    }

    /** Payload bytes of the message that takes exactly [size] bytes, unless its length field grows (RFC 8323 §3.2). */
    private fun payloadFor(size: Int): Int = size - (limits(size).size(message(size)) - size)

    @Test
    fun rfc3610Section2AProtectedMessageHasAtMost65535BytesWhateverThePeerTakes() {
        val largest = payloadFor(65_535 - reserve)
        for (maxMessageSize in listOf(65_535, 65_536, 66_048, Int.MAX_VALUE)) {
            val limits = limits(maxMessageSize)
            assertTrue(limits.fits(message(largest), reserve), "$limits")
            assertFalse(limits.fits(message(largest + 1), reserve), "$limits")
        }
    }

    @Test
    fun rfc8323Section5_3_1WithoutMessageSecurityThePeersLimitIsTheOnlyOne() {
        val largest = payloadFor(66_048)
        assertTrue(limits(66_048).fits(message(largest), reserve = 0))
        assertFalse(limits(66_048).fits(message(largest + 1), reserve = 0))
        assertTrue(limits(Int.MAX_VALUE).fits(message(1_000_000), reserve = 0))
    }

    @Test
    fun aSmallerLimitOfThePeerHoldsUnderMessageSecurityToo() {
        val limits = limits(2_048)
        assertTrue(limits.fits(message(1_900), reserve))
        assertFalse(limits.fits(message(2_000), reserve))
        assertTrue(limits.fits(message(2_000), reserve = 0))
    }

    /**
     * RFC 8613 §4.1.3.4.2: "Messages exceeding this size SHOULD be fragmented by the sending endpoint using Inner Block
     * options". The size is MAX_UNFRAGMENTED_SIZE.
     */
    @Test
    fun rfc8613Section4_1_3_4_2AProtectedMessageIsAtMostMaxUnfragmentedSize() {
        val limits = MessageLimits(
            65_536, ReliableMessageCodec.Tcp, allowsBert = true, isReliable = true, maxUnfragmentedSize = 2_048,
        )
        val largest = payloadFor(2_048 - reserve)
        assertEquals(2_048, limits.maxProtectedSize)
        assertTrue(limits.fits(message(largest), reserve))
        assertFalse(limits.fits(message(largest + 1), reserve))
        assertTrue(limits.fits(message(10_000), reserve = 0), "only message security has this limit")
    }

    /** RFC 8323 §6: the guide's Max-Message-Size takes 64 blocks in one message, and 63 when it is protected. */
    @Test
    fun rfc8323Section6ABertMessageLeavesRoomForItsProtection() {
        val header = message(0)
        assertEquals(64 * 1024, Blockwise.bertSizing(limits(66_048), header, reserve = 0)?.chunk)
        for (maxMessageSize in listOf(66_048, Int.MAX_VALUE)) {
            assertEquals(63 * 1024, Blockwise.bertSizing(limits(maxMessageSize), header, reserve)?.chunk)
        }
    }
}
