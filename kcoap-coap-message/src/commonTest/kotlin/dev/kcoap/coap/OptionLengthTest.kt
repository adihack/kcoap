package dev.kcoap.coap

import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.transport.CoapScheme
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Option values of every length, as a peer may send them. RFC 7252 §5.4.3: a value outside the length range of its
 * option is treated like an unrecognized option, so an elective one is ignored (§5.4.1), and none of them makes a
 * getter of an elective option or `toString`, which every log line of a message runs, throw.
 */
class OptionLengthTest {
    /** [definition] with a value of [length] bytes, none of them zero, all of them ASCII. */
    private fun option(definition: OptionDefinition, length: Int) =
        CoapOption(definition.number, ByteArray(length) { (it % 127 + 1).toByte() })

    /** What the typed getter of each elective option gives for a single option; null or empty when it is ignored. */
    private val electiveGetters: Map<OptionDefinition, (OptionSet) -> Any?> = mapOf(
        CoapOptions.OBSERVE to { it.observe },
        CoapOptions.CONTENT_FORMAT to { it.contentFormat },
        CoapOptions.SIZE1 to { it.size1 },
        CoapOptions.SIZE2 to { it.size2 },
        CoapOptions.HOP_LIMIT to { it.hopLimit },
        CoapOptions.NO_RESPONSE to { it.noResponse },
        CoapOptions.ECHO to { it.echo },
        CoapOptions.ETAG to { it.etags.singleOrNull() },
        CoapOptions.REQUEST_TAG to { it.requestTags.singleOrNull() },
        CoapOptions.LOCATION_PATH to { it.locationPath.singleOrNull() },
        CoapOptions.LOCATION_QUERY to { it.locationQuery.singleOrNull() },
        // Max-Age has a default instead of null (§5.10.5), which the values used here never are.
        CoapOptions.MAX_AGE to { options -> options.maxAge.takeIf { it != 60L } },
    )

    @Test
    fun everyElectiveOptionOfTheRegistryIsCovered() {
        assertEquals(CoapOptions.all.filter { !it.isCritical }.toSet(), electiveGetters.keys)
    }

    @Test
    fun rfc7252Section5_4_3AnElectiveOptionOfABadLengthIsIgnored() {
        for ((definition, getter) in electiveGetters) {
            for (length in lengthsAround(definition)) {
                val options = OptionSet.of(listOf(option(definition, length)))
                val value = getter(options)
                if (length in definition.minLength..definition.maxLength) {
                    assertNotNull(value, "$definition of $length bytes")
                } else {
                    assertNull(value, "$definition of $length bytes")
                }
            }
        }
        assertEquals(60L, OptionSet.of(listOf(option(CoapOptions.MAX_AGE, 5))).maxAge, "RFC 7252 §5.10.5 default")
        assertEquals(0L, OptionSet.of(listOf(option(CoapOptions.MAX_AGE, 0))).maxAge, "an empty value is zero")
    }

    @Test
    fun rfc7252Section5_4_3AnOptionOfABadLengthLeavesTheOthersOfItsNumber() {
        val etags = OptionSet.build {
            etag(byteArrayOf(1))
            etag(ByteArray(9))
            etag(byteArrayOf(2))
        }
        assertEquals(listOf(1, 2), etags.etags.map { it.single().toInt() })
        assertEquals(3, etags.all(CoapOptions.ETAG.number).size, "raw access shows what the peer sent")
    }

    /** §5.4.5: only the first occurrence of an option that is not repeatable counts, also when it is ignored. */
    @Test
    fun rfc7252Section5_4_5ASecondOccurrenceDoesNotReplaceAnIgnoredFirstOne() {
        val observes = listOf(option(CoapOptions.OBSERVE, 8), CoapOption.uint(CoapOptions.OBSERVE.number, 1))
        val options = OptionSet.of(observes)
        assertNull(options.observe)
    }

    @Test
    fun isWellFormedFollowsTheRegistry() {
        assertTrue(option(CoapOptions.BLOCK2, 3).isWellFormed)
        assertEquals(false, option(CoapOptions.BLOCK2, 4).isWellFormed)
        assertEquals(false, option(CoapOptions.URI_HOST, 0).isWellFormed)
        assertTrue(CoapOption(65000, ByteArray(300) { -1 }).isWellFormed, "nothing is known of this number")
    }

    /** RFC 7252 §3.2: "string: A Unicode string that is encoded using UTF-8 [RFC3629] in Net-Unicode form". */
    @Test
    fun rfc7252Section3_2AStringThatIsNotUtf8IsNotWellFormed() {
        val strings = CoapOptions.all.filter { it.format == OptionFormat.STRING }
        assertTrue(CoapOptions.URI_PATH in strings && CoapOptions.URI_QUERY in strings)
        for (definition in strings) {
            for ((what, bytes) in NOT_UTF8) {
                val option = CoapOption(definition.number, bytes)
                assertEquals(false, option.isWellFormed, "$definition: $what")
                assertTrue(option.toString().startsWith(definition.name))
            }
            for (text in listOf("a", "\u007F", "\u00FC", "\u20AC", "\uD83D\uDE00", "\uFFFD")) {
                assertTrue(CoapOption.string(definition.number, text).isWellFormed, "$definition: $text")
            }
        }
        // Bytes of a number are no text.
        assertTrue(CoapOption(CoapOptions.ETAG.number, NOT_UTF8.values.first()).isWellFormed)
        val bad = NOT_UTF8.values.map { CoapOption(CoapOptions.LOCATION_PATH.number, it) }
        val good = CoapOption.string(CoapOptions.LOCATION_PATH.number, "ok")
        assertEquals(listOf("ok"), OptionSet.of(bad + good).locationPath)
    }

    /**
     * With TRACE on, both messaging layers log every message they receive, inside the state machine: an option that
     * cannot be printed would drop the datagram, and over TCP close the connection.
     */
    @Test
    fun noOptionValueMakesToStringThrow() {
        for (definition in CoapOptions.all) {
            for (length in 0..20) {
                val option = option(definition, length)
                assertTrue(option.toString().startsWith(definition.name), "$option")
                // As it arrives: decoded from a datagram, in a message of any class.
                for (code in listOf(CoapCode.GET, CoapCode.CONTENT, CoapCode.CSM)) {
                    val message = CoapMessage.build { this.code = code; options { add(option) } }
                    assertTrue(UdpMessageCodec.decode(UdpMessageCodec.encode(message)).toString().isNotEmpty())
                }
            }
        }
        assertEquals("No-Response: 0102030405060708", option(CoapOptions.NO_RESPONSE, 8).toString())
        assertEquals("No-Response: 1", option(CoapOptions.NO_RESPONSE, 1).toString())
        assertEquals("65000: 0102", CoapOption(65000, byteArrayOf(1, 2)).toString())
    }

    /** Not peer input: raw access keeps its contract, and says what is wrong instead of a truncated number. */
    @Test
    fun uintValueRefusesMoreThanSevenBytes() {
        assertEquals(0x01020304050607, option(CoapOptions.SIZE1, 7).uintValue())
        assertFailsWith<IllegalStateException> { option(CoapOptions.SIZE1, 8).uintValue() }
    }

    @Test
    fun rfc7252Section6_5NoUriIsBuiltFromAPeersOptionsOfABadLength() {
        fun uri(vararg options: CoapOption) =
            CoapUri.fromOptionsOrNull(CoapScheme.COAP, "192.0.2.1", 5683, OptionSet.of(options.toList()))
        assertEquals("coap://192.0.2.1:258", uri(option(CoapOptions.URI_PORT, 2)).toString().removeSuffix("/"))
        // Five bytes would be port 80 if the number were cut to 32 bits.
        assertNull(uri(CoapOption(CoapOptions.URI_PORT.number, byteArrayOf(1, 0, 0, 0, 80))))
        assertNull(uri(option(CoapOptions.URI_PORT, 8)))
        assertNull(uri(option(CoapOptions.URI_HOST, 0)))
        assertNull(uri(CoapOption.string(CoapOptions.URI_HOST.number, "h".repeat(256))))
        assertNull(uri(CoapOption.string(CoapOptions.URI_PATH.number, "p".repeat(256))))
        assertNull(uri(CoapOption.string(CoapOptions.URI_QUERY.number, "q".repeat(256))))
        assertNull(uri(CoapOption(CoapOptions.URI_PATH.number, byteArrayOf(-1))), "not the path of a U+FFFD")
        assertNull(uri(CoapOption(CoapOptions.URI_QUERY.number, byteArrayOf('a'.code.toByte(), -1))))
        assertNull(uri(CoapOption(CoapOptions.URI_HOST.number, byteArrayOf(-1))))
        // Options that make no part of the URI do not matter.
        assertNotNull(uri(option(CoapOptions.OBSERVE, 8)))
    }

    /** Every length up to 9 bytes, which is past what a uint can have, and around the option's own bounds. */
    private fun lengthsAround(definition: OptionDefinition): Set<Int> =
        ((0..9) + (definition.maxLength - 1..definition.maxLength + 1)).filter { it >= 0 }.toSet()

    private companion object {
        private fun bytes(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }

        /** RFC 3629 §3 and §4: byte sequences that are no UTF-8. */
        val NOT_UTF8 = mapOf(
            "a byte of no character" to bytes(0xFF),
            "a continuation without its start" to bytes('a'.code, 0x80),
            "a start without its continuation" to bytes(0xC3),
            "an overlong slash" to bytes(0xC0, 0xAF),
            "half of a surrogate pair" to bytes(0xED, 0xA0, 0x80),
            "beyond U+10FFFF" to bytes(0xF4, 0x90, 0x80, 0x80),
            "Latin-1" to bytes('T'.code, 0xFC, 'r'.code),
        )
    }
}
