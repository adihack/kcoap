package dev.kcoap.coap

import dev.kcoap.transport.CoapScheme
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What reaches the options of a request from the text of a URI: RFC 3986 §3 and §5.2.4, RFC 7252 §5.10.1 and §6. */
class CoapUriTest {
    @Test
    fun rfc7252Section6_4DotSegmentsAreResolvedAndNeverSent() {
        val paths = mapOf(
            "/a/../b" to listOf("b"),
            "/a/b/c/./../../g" to listOf("a", "g"), // RFC 3986 §5.2.4's own example
            "/mid/content=5/../6" to listOf("mid", "6"),
            "/../../config" to listOf("config"),
            "/a/b/.." to listOf("a", ""),
            "/a/." to listOf("a", ""),
            "/a/.." to emptyList(),
            "/." to emptyList(),
            "/.." to emptyList(),
            "/a//../b" to listOf("a", "b"),
            "/a/.../..b/c." to listOf("a", "...", "..b", "c."),
        )
        for ((path, segments) in paths) {
            assertEquals(segments, CoapUri.parse("coap://h$path").pathSegments, path)
            assertEquals(segments, CoapUri.parse("coap://h$path?a/../b").toOptions().uriPath, path)
        }
        assertEquals(listOf("a/../b"), CoapUri.parse("coap://h/?a/../b").querySegments, "a query has no segments")
    }

    /** RFC 7252 §5.10.1, §5.10.7. RFC 3986 §6.2.2.2: `%2E` is a dot, only hidden. */
    @Test
    fun rfc7252Section5_10_1NoWayLeadsToADotSegment() {
        for (path in listOf("/a/%2e%2E/b", "/%2e", "/.%2e/x", "/a%2F..%2Fb/%2E.")) assertRefused("coap://h$path")
        for (segment in listOf(".", "..")) {
            assertFailsWith<IllegalArgumentException> { CoapUri(CoapScheme.COAP, "h", pathSegments = listOf("a", segment)) }
            assertFailsWith<IllegalArgumentException> { OptionSet.build { uriPath("a/$segment/b") } }
            assertFailsWith<IllegalArgumentException> { OptionSet.build { uriPathSegments(listOf(segment)) } }
            assertFailsWith<IllegalArgumentException> { OptionSet.build { locationPath(segment) } }

            // A peer's own options hold what they hold; no URI is made of them.
            val received = OptionSet.of(listOf(CoapOption.string(CoapOptions.URI_PATH.number, segment)))
            assertNull(CoapUri.fromOptionsOrNull(CoapScheme.COAP, "192.0.2.1", 5683, received))
            assertFailsWith<IllegalArgumentException> { CoapUri.fromOptions(CoapScheme.COAP, "192.0.2.1", 5683, received) }
        }
    }

    @Test
    fun rfc3986Section2_5TextNextToAPercentEncodingKeepsItsCharacters() {
        assertEquals(listOf("room \uD83D\uDE00"), CoapUri.parse("coap://h/room%20\uD83D\uDE00").pathSegments)
        assertEquals(listOf("\uD83D\uDE00"), CoapUri.parse("coap://h/%F0%9F%98%80").pathSegments)
        assertEquals(listOf("t=\u00FC \uD83D\uDE00"), CoapUri.parse("coap://h/?t=\u00FC%20\uD83D\uDE00").querySegments)
    }

    /** Replaced by U+FFFD, `%FF` and `%FE` would name one resource. */
    @Test
    fun rfc7252Section6_4WhatIsNoUtf8IsRefused() {
        for (encoded in listOf("%FF", "%FE", "%C0%AF", "%ED%A0%80", "%F0%9F%98", "a%80")) {
            assertRefused("coap://h/$encoded")
            assertRefused("coap://h/?$encoded")
            assertRefused("coap://h$encoded/")
        }
        assertRefused("coap://h/\uD83D")
        assertRefused("coap://h/%20\uDE00")
        assertFailsWith<IllegalArgumentException> { CoapUri(CoapScheme.COAP, "h", pathSegments = listOf("\uD83D")) }
    }

    /** RFC 7252 §6.1 has no user information, and a password would go out as part of the host's name. */
    @Test
    fun rfc7252Section6_1UserInformationIsRefused() {
        assertRefused("coap://user@h/")
        assertRefused("coap://user:secret@h/")
        assertRefused("coap://user:5683@h/")
        assertEquals("a@b", CoapUri.parse("coap://a%40b/").host)
    }

    /** An exception's message ends up in logs, where a password has no place, so it names the fault alone. */
    @Test
    fun rfc3986Section7_5ThePasswordOfAUriIsNotRepeated() {
        val base = CoapUri.parse("coap://h/")
        for (rest in listOf("h/", "h:80x/", "h/#a", "h")) {
            for (text in listOf("coap://user:secret@$rest", "http://user:secret@$rest", "//user:secret@$rest")) {
                val failure = assertFailsWith<IllegalArgumentException>(text) { base.resolve(text) }
                val message = failure.message.orEmpty()
                assertTrue("user information" in message && "secret" !in message, message)
            }
        }
        assertEquals(listOf("a@b"), CoapUri.parse("coap://h/a@b?c@d").pathSegments)
        assertEquals(listOf("", "a@b"), CoapUri.parse("coap://h//a@b").pathSegments)
    }

    @Test
    fun rfc3986Section3_2_3APortIsDigitsUpToTheSlash() {
        for (text in listOf("coap://h:80x/", "coap://h:x", "coap://[::1]x/", "coap://h:-1/", "coap://h:0x50/")) assertRefused(text)
        assertEquals(5683, CoapUri.parse("coap://h:/").port, "an empty port is the default (RFC 3986 §3.2.3)")
    }

    /** RFC 7252 §5.10, table 4: Uri-Host is 1 to 255 bytes, Uri-Path and Uri-Query are 0 to 255. */
    @Test
    fun rfc7252Section5_10PartsThatFitNoOptionAreRefused() {
        val longest = "\u00FC".repeat(127) + "x"
        val encoded = "%C3%BC".repeat(127) + "x"
        val uri = CoapUri.parse("coap://$encoded/$encoded?$encoded")
        assertEquals(listOf(longest), uri.pathSegments)
        assertEquals(listOf(longest), uri.querySegments)
        assertEquals(longest, uri.host)

        assertRefused("coap://${encoded}x/")
        assertRefused("coap://h/a/${encoded}x")
        assertRefused("coap://h/?a&${encoded}x")
        assertFailsWith<IllegalArgumentException> { CoapUri(CoapScheme.COAP, "h", querySegments = listOf(longest + "x")) }
    }

    /** RFC 3986 §3.2.2: what matches no `IPv4address` is a registered name, which the server has to be told. */
    @Test
    fun rfc3986Section3_2_2AHostThatOnlyLooksLikeAnAddressIsAName() {
        for (name in listOf("999.1.1.1", "010.0.0.1", "1.2.3", "1.2.3.4.5")) {
            val uri = CoapUri.parse("coap://$name/")
            assertFalse(uri.isIpLiteral, name)
            assertEquals(name, uri.toOptions().uriHost)
        }
        assertTrue(CoapUri.parse("coap://192.0.2.255/").isIpLiteral)
    }

    @Test
    fun rfc7252Section6_5AUriOfAnyTextParsesBack() {
        val random = Random(0x3986)
        repeat(2_000) {
            val path = List(random.nextInt(1, 4)) { randomText(random) }.filterNot { it == "." || it == ".." }
            val query = List(random.nextInt(3)) { randomText(random) }
            val uri = CoapUri(CoapScheme.COAP, "h", pathSegments = path, querySegments = query)
            val parsed = CoapUri.parse(uri.toString())
            assertEquals(uri, parsed)
            assertEquals(path, parsed.pathSegments, "$uri")
            assertEquals(query, parsed.querySegments, "$uri")
        }
    }

    /**
     * RFC 7252 §6.5: what a peer put into Uri-Host is a name unless it is an address, and shows as one line of text.
     */
    @Test
    fun aHostWithAColonThatIsNoAddressIsEncoded() {
        for (host in listOf("x\n2026 error: \u001b[2j", "a:b", "::g", "[::1", "x::1%eth0")) {
            val uri = CoapUri.fromOptions(CoapScheme.COAP, "192.0.2.1", 5683, OptionSet.build { uriHost(host) })
            assertTrue("$uri".all { it.code in 0x21..0x7E }, "$uri")
            assertEquals(host, CoapUri.parse("$uri").host.also { assertEquals(uri, CoapUri.parse("$uri")) }, "$uri")
        }
        assertEquals("coap://[2001:db8::1]:1234/", CoapUri(CoapScheme.COAP, "2001:db8::1", 1234).toString())
        assertEquals("coap://[fe80::1%eth0]/", CoapUri(CoapScheme.COAP, "fe80::1%eth0").toString())
        assertEquals("coap://[fe80::1%a%0Ab]/", CoapUri(CoapScheme.COAP, "fe80::1%a\nb").toString())
    }

    private fun assertRefused(text: String) {
        assertNull(CoapUri.parseOrNull(text), text)
        assertFailsWith<IllegalArgumentException>(text) { CoapUri.parse(text) }
    }

    /** One to twenty characters, of every length in UTF-8 and with the ones a URI gives a meaning. */
    private fun randomText(random: Random): String = buildString {
        repeat(random.nextInt(1, 21)) {
            when (random.nextInt(4)) {
                0 -> append("%/?#&=.:@ <>\"[]+\u0000"[random.nextInt(17)])
                1 -> append(random.nextInt(0x20, 0x7F).toChar())
                2 -> append(random.nextInt(0x80, 0xD800).toChar())
                else -> append(random.nextInt(0xD800, 0xDC00).toChar()).append(random.nextInt(0xDC00, 0xE000).toChar())
            }
        }
    }
}
