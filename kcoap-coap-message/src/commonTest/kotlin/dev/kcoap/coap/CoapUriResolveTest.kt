package dev.kcoap.coap

import dev.kcoap.transport.CoapScheme
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

/** [CoapUri.resolve] and [CoapUri.resolveOrNull], and the options of a request to another endpoint than the URI names. */
class CoapUriResolveTest {
    /** RFC 3986 §5.4's base with a scheme of CoAP. */
    private val base = CoapUri.parse("coap://a/b/c/d;p?q")

    @Test
    fun rfc3986Section5_4_1NormalExamples() {
        val examples = mapOf(
            "g" to "coap://a/b/c/g",
            "./g" to "coap://a/b/c/g",
            "g/" to "coap://a/b/c/g/",
            "/g" to "coap://a/g",
            "//g" to "coap://g",
            "?y" to "coap://a/b/c/d;p?y",
            "g?y" to "coap://a/b/c/g?y",
            ";x" to "coap://a/b/c/;x",
            "g;x" to "coap://a/b/c/g;x",
            "" to "coap://a/b/c/d;p?q",
            "." to "coap://a/b/c/",
            "./" to "coap://a/b/c/",
            ".." to "coap://a/b/",
            "../" to "coap://a/b/",
            "../g" to "coap://a/b/g",
            "../.." to "coap://a/",
            "../../" to "coap://a/",
            "../../g" to "coap://a/g",
        )
        for ((reference, expected) in examples) assertResolves(expected, reference)
    }

    @Test
    fun rfc3986Section5_4_2AbnormalExamples() {
        val examples = mapOf(
            "../../../g" to "coap://a/g",
            "../../../../g" to "coap://a/g",
            "/./g" to "coap://a/g",
            "/../g" to "coap://a/g",
            "g." to "coap://a/b/c/g.",
            ".g" to "coap://a/b/c/.g",
            "g.." to "coap://a/b/c/g..",
            "..g" to "coap://a/b/c/..g",
            "./../g" to "coap://a/b/g",
            "./g/." to "coap://a/b/c/g/",
            "g/./h" to "coap://a/b/c/g/h",
            "g/../h" to "coap://a/b/c/h",
            "g;x=1/./y" to "coap://a/b/c/g;x=1/y",
            "g;x=1/../y" to "coap://a/b/c/y",
            "g?y/./x" to "coap://a/b/c/g?y/./x",
            "g?y/../x" to "coap://a/b/c/g?y/../x",
        )
        for ((reference, expected) in examples) assertResolves(expected, reference)
    }

    /** The other examples of §5.4: no CoAP URI has a fragment (RFC 7252 §6.4 step 4), or the scheme of `g:h`. */
    @Test
    fun rfc3986Section5_4WhatIsNoCoapUriIsRefused() {
        val refused = listOf(
            "#s", "g#s", "g?y#s", "g;x?y#s", "g#s/./x", "g#s/../x", "//g#s", "#", "g:h", "http:g", "coap:g", "http://a/",
            "//", "///g", "//g:0/", "//u@g/", "%zz", "?%FF", "%2e%2e/g", "g\n#s\n",
        )
        for (reference in refused) {
            assertNull(base.resolveOrNull(reference), reference)
            assertFailsWith<IllegalArgumentException>(reference) { base.resolve(reference) }
        }
    }

    @Test
    fun anAbsoluteReferenceStandsForItself() {
        assertResolves("coaps://b:1/x/y?z", "coaps://b:1/x/../x/y?z")
        assertResolves("coap+tcp://[2001:db8::1]/", "COAP+TCP://[2001:DB8::1]")
    }

    @Test
    fun rfc3986Section5_2_3TheBaseKeepsItsAuthorityAndItsEncodedNames() {
        // An address with a zone has no text a URI may hold (RFC 6874), so it must not pass through one.
        val linkLocal = CoapUri(CoapScheme.COAPS, "fe80::1%eth0", 61616, listOf("a/b", "50%", "x"), listOf("q=1&2"))
        val sibling = linkLocal.resolve("y%20z")
        assertEquals("fe80::1%eth0", sibling.host)
        assertEquals(61616, sibling.port)
        assertEquals(CoapScheme.COAPS, sibling.scheme)
        assertEquals(listOf("a/b", "50%", "y z"), sibling.pathSegments)
        assertEquals(emptyList(), sibling.querySegments)
        assertEquals(linkLocal, linkLocal.resolve(""))

        val root = CoapUri.parse("coap://h")
        assertEquals(listOf("g"), root.resolve("g").pathSegments)
        assertEquals(listOf(""), root.resolve("?").querySegments, "a query that is there and empty")
    }

    @Test
    fun rfc7252Section6_4TheServerSeesTheAuthorityWhereverTheRequestGoes() {
        val name = CoapUri.parse("coap://sensor.example/a")
        assertEquals("sensor.example", name.toOptions("192.0.2.1", 5683).uriHost)
        assertNull(name.toOptions("192.0.2.1", 5683).uriPort)
        assertEquals(5683, name.toOptions("192.0.2.1", 61616).uriPort)

        val v4 = CoapUri.parse("coap://192.0.2.1/a")
        assertNull(v4.toOptions("192.0.2.1", 5683).uriHost)
        assertNull(v4.toOptions("::ffff:192.0.2.1", 5683).uriHost, "one address in two texts")
        assertEquals("192.0.2.1", v4.toOptions("10.0.0.1", 5683).uriHost)
        assertEquals("192.0.2.1", v4.toOptions("gateway.example", 5683).uriHost)

        val v6 = CoapUri.parse("coap://[2001:db8::1]/a")
        assertNull(v6.toOptions("2001:DB8:0::1", 5683).uriHost)
        val elsewhere = v6.toOptions("10.0.0.1", 61616)
        assertEquals("[2001:db8::1]", elsewhere.uriHost, "§6.5 step 2 wants an IP-literal")
        for (back in listOf(CoapUri.fromOptions(v6.scheme, "10.0.0.1", 61616, elsewhere), CoapUri.fromOptionsOrNull(v6.scheme, "10.0.0.1", 61616, elsewhere))) {
            assertEquals(v6, back)
        }

        val linkLocal = CoapUri(CoapScheme.COAP, "fe80::1%eth0")
        assertNull(linkLocal.toOptions("fe80::1%2", 5683).uriHost)
        assertEquals("[fe80::1]", linkLocal.toOptions("10.0.0.1", 5683).uriHost, "a zone stays on its node")
    }

    private fun assertResolves(expected: String, reference: String) {
        assertEquals(CoapUri.parse(expected), base.resolve(reference), "\"$reference\"")
        assertEquals(CoapUri.parse(expected), base.resolveOrNull(reference), "\"$reference\"")
    }
}
