package dev.kcoap.coap.server

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.OptionSet
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame

/** The values and texts of RFC 8768 that a proxy reads and writes; `ProxyHopLimitTest` has the messages. */
class HopLimitTest {
    private fun of(vararg value: Int): Int? =
        HopLimit.of(OptionSet.build { add(CoapOptions.HOP_LIMIT.number, value.map { it.toByte() }.toByteArray()) })

    /** §3: one byte, 1 to 255. The option has no other length, not even with leading zeros. */
    @Test
    fun rfc8768Section3TheValueIsAByte() {
        assertNull(HopLimit.of(OptionSet.EMPTY))
        assertEquals(1, of(1))
        assertEquals(16, of(16))
        assertEquals(255, of(255))
        assertEquals(HopLimit.INVALID, of())
        assertEquals(HopLimit.INVALID, of(0))
        assertEquals(HopLimit.INVALID, of(1, 0))
        assertEquals(HopLimit.INVALID, of(0, 16))
    }

    private fun relayed(text: String, name: String = "me"): String? =
        HopLimit.relayed(
            CoapResponse(CoapCode.HOP_LIMIT_REACHED, OptionSet.EMPTY, text.encodeToByteArray()), name,
        )?.payloadAsText()

    /** §4: each proxy prepends its name, separated by a space, and does not forward a response that has it. */
    @Test
    fun rfc8768Section4EachProxyPrependsItsName() {
        assertEquals("me", relayed(""))
        assertEquals("me a", relayed("a"))
        assertEquals("me b a", relayed("b a"))
        assertNull(relayed("me"))
        assertNull(relayed("b me a"))
        assertNull(relayed("b  me"))
        assertEquals("me meme", relayed("meme"), "another name that has ours in it")
        assertEquals("me ME", relayed("ME"))
    }

    /** §4: the name is left out where it does not fit. What a server sends there is no text in all cases. */
    @Test
    fun aLongOrBrokenDiagnosticGoesOnAsItIs() {
        val long = CoapResponse(CoapCode.HOP_LIMIT_REACHED, OptionSet.EMPTY, ByteArray(1022) { 'x'.code.toByte() })
        assertSame(long, HopLimit.relayed(long, "me"))
        val fits = CoapResponse(CoapCode.HOP_LIMIT_REACHED, OptionSet.EMPTY, ByteArray(1021) { 'x'.code.toByte() })
        assertEquals(1024, HopLimit.relayed(fits, "me")?.payloadSize)
        val broken = CoapResponse(CoapCode.HOP_LIMIT_REACHED, OptionSet.EMPTY, byteArrayOf(-1, 0x20, -2))
        val passed = assertNotNull(HopLimit.relayed(broken, "me"))
        assertEquals(listOf<Byte>(0x6d, 0x65, 0x20, -1, 0x20, -2), passed.payload.toList())
    }
}
