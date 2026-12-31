package dev.kcoap.coap

import dev.kcoap.coap.codec.CoapFormatException
import dev.kcoap.coap.codec.ReliableMessageCodec
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.common.toHex
import dev.kcoap.testkit.ByteMutator
import dev.kcoap.transport.CoapScheme
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Encoding and decoding are inverse, for any valid message, URI, block option and link, not only for the examples of
 * the RFCs; and a message that decodes has no second encoding. The seeds are fixed, so a failure reproduces.
 */
class RoundTripPropertyTest {
    /** Any message a peer may send, with option numbers and lengths around the borders of their fields (RFC 7252 §3.1). */
    private fun randomMessage(random: Random): CoapMessage = CoapMessage.build {
        type = CoapMessageType.entries.random(random)
        val codes = listOf(0x01 until 0x20, 0x40 until 0xC0, 0xE1 until 0xE6)
        code = CoapCode(codes.random(random).random(random))
        messageId = random.nextInt(0x10000)
        token = random.nextBytes(random.nextInt(0, 9))
        var number = 0
        options {
            repeat(random.nextInt(0, 6)) {
                number += listOf(0, 1, 12, 13, 14, 268, 269, 270, random.nextInt(1, 9_000)).random(random)
                val length = listOf(0, 1, 12, 13, 14, 268, 269, 270, random.nextInt(0, 40)).random(random)
                add(number, random.nextBytes(length))
            }
        }
        payload = random.nextBytes(listOf(0, 1, random.nextInt(0, 300)).random(random))
    }

    @Test
    fun rfc7252Section3EveryMessageSurvivesEveryFraming() {
        val random = Random(0x7252)
        repeat(1_500) {
            val message = randomMessage(random)
            assertEquals(message, UdpMessageCodec.decode(UdpMessageCodec.encode(message)))
            // Over reliable transports there is neither a type nor a Message ID (RFC 8323 §3.2).
            for (codec in listOf(ReliableMessageCodec.Tcp, ReliableMessageCodec.WebSocket)) {
                val decoded = codec.decode(codec.encode(message))
                assertEquals(message.code, decoded.code)
                assertContentEquals(message.token, decoded.token)
                assertEquals(message.options, decoded.options)
                assertContentEquals(message.payload, decoded.payload)
            }
        }
    }

    /**
     * RFC 7252 §3.1 gives each option delta and length one form, and RFC 8323 §3.2 each message length: two byte
     * strings never decode to one message, or a filter in front of an endpoint could see another message than it does.
     */
    @Test
    fun rfc7252Section3_1WhatDecodesHasNoOtherEncoding() {
        val random = Random(0x7253)
        var accepted = 0
        repeat(6_000) { round ->
            val codec = if (round % 2 == 0) UdpMessageCodec else ReliableMessageCodec.Tcp
            val input = ByteMutator.mutate(codec.encode(randomMessage(random)), random)
            val message = try {
                codec.decode(input)
            } catch (_: CoapFormatException) {
                return@repeat
            }
            accepted++
            assertEquals(input.toHex(), codec.encode(message).toHex())
        }
        assertTrue(accepted in 500..5_500, "both kinds are covered: $accepted accepted")
    }

    /** RFC 7252 §3.2: an unsigned integer is sent in the fewest bytes, and read with any number of leading zeros. */
    @Test
    fun rfc7252Section3_2UintsAreMinimalWhenSentAndLenientWhenRead() {
        val random = Random(0x7254)
        for (bits in 0..55) {
            repeat(8) {
                val value = if (bits == 0) 0L else (1L shl bits - 1) or random.nextLong(1L shl bits - 1)
                val bytes = CoapOption.uint(6, value).value
                assertEquals((bits + 7) / 8, bytes.size, "$value")
                assertEquals(value, CoapOption(6, bytes).uintValue())
                val padded = ByteArray(7 - bytes.size) + bytes
                assertEquals(value, CoapOption(6, padded).uintValue(), "$value with leading zeros")
            }
        }
    }

    /** RFC 7959 §2.2: every NUM, M and SZX, the reserved 7 of RFC 8323 §6 included. */
    @Test
    fun rfc7959Section2_2BlockOptionsAreTheirInteger() {
        val random = Random(0x7959)
        val numbers = listOf(0L, 1L, 15L, 16L, 4095L, 4096L, BlockOption.MAX_NUMBER) +
            List(200) { random.nextLong(BlockOption.MAX_NUMBER + 1) }
        for (number in numbers) {
            for (exponent in 0..7) {
                for (more in listOf(false, true)) {
                    val block = BlockOption(number, more, exponent)
                    val decoded = BlockOption.fromUint(block.toUint())
                    assertEquals(block, decoded)
                    val fields = listOf(decoded.number, decoded.more, decoded.sizeExponent)
                    assertEquals(listOf(number, more, exponent), fields)
                }
            }
        }
    }

    /** RFC 7252 §6.4 and §6.5: a URI is the options of its request, and those are the URI, segment by segment. */
    @Test
    fun rfc7252Section6_5AUriAndItsOptionsAreInverse() {
        val random = Random(0x7255)
        val hosts = listOf("example.com", "192.0.2.7", "2001:db8::7", "a b", "ü", "999.1.1.1", "x".repeat(255))
        repeat(2_000) {
            val uri = CoapUri(
                CoapScheme.entries.random(random),
                hosts.random(random),
                listOf(5683, 5684, 80, 1, 65535).random(random),
                List(random.nextInt(4)) { text(random) }.filterNot { it == "." || it == ".." },
                List(random.nextInt(4)) { text(random) },
            )
            val destination = listOf("192.0.2.7", "198.51.100.1", "2001:db8::7").random(random)
            val port = listOf(5683, 5684, 80).random(random)
            // The options as they arrive: encoded, and at a server that knows the address it was reached at.
            val sent = CoapMessage.build {
                code = CoapCode.GET
                replaceOptions(uri.toOptions(destination, port))
            }
            val received = UdpMessageCodec.decode(UdpMessageCodec.encode(sent)).options
            val again = CoapUri.fromOptions(uri.scheme, destination, port, received)
            assertEquals(uri.host, again.host, "$uri at $destination")
            assertEquals(uri.port, again.port, "$uri at $destination")
            assertEquals(uri.pathSegments, again.pathSegments, "$uri")
            assertEquals(uri.querySegments, again.querySegments, "$uri")
            assertEquals(uri, CoapUri.parse(uri.toString()))
        }
    }

    /** RFC 6690 §2: links keep their targets and attributes, whatever text these hold. */
    @Test
    fun rfc6690Section2LinksSurviveTheirDocument() {
        val random = Random(0x6690)
        val names = listOf("rt", "if", "ct", "sz", "title", "obs", "title*", "foo")
        repeat(2_000) {
            val links = List(random.nextInt(0, 5)) {
                WebLink(
                    target = "/" + text(random).filterNot { it == '>' },
                    attributes = List(random.nextInt(0, 5)) {
                        names.random(random) to when (random.nextInt(4)) {
                            0 -> null
                            1 -> random.nextInt(0, 70_000).toString()
                            else -> text(random)
                        }
                    },
                )
            }
            val document = LinkFormat.serialize(links)
            assertEquals(links, LinkFormat.parse(document), document)
        }
    }

    /** Up to 12 characters of every length in UTF-8, those with a meaning in URIs and documents among them. */
    private fun text(random: Random): String = buildString {
        repeat(random.nextInt(0, 13)) {
            when (random.nextInt(5)) {
                0, 1 -> append("%/?#&=.:@ <>\"[]+\\;,\n\u0000".random(random))
                2 -> append(random.nextInt(0x20, 0x7F).toChar())
                3 -> append(random.nextInt(0x80, 0xD800).toChar())
                else -> append(random.nextInt(0xD800, 0xDC00).toChar()).append(random.nextInt(0xDC00, 0xE000).toChar())
            }
        }
    }
}
