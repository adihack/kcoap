package dev.kcoap.coap

import dev.kcoap.coap.ProxyFixture.Companion.LONG
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

/** Hop-Limit (RFC 8768) through a proxy, through two of them, and round in a circle. */
class ProxyHopLimitTest {
    private suspend fun ProxyFixture.passed(hopLimit: Int?): Pair<CoapMessage, Int?> {
        val before = forwarded.size
        val response = raw().ask {
            options {
                proxyUri("coap://10.20.0.7/r")
                hopLimit?.let { hopLimit(it) }
            }
        }
        return response to forwarded.drop(before).firstOrNull()?.options?.hopLimit
    }

    @Test
    fun rfc8768Section3InsertedAndDecremented() = runTest {
        val setup = proxied {
            verifiesClientAddresses = false
            initialHopLimit = 5
        }
        setup.origin { resource("r") { get { CoapResponse.content("ok") } } }
        for ((received, expected) in listOf(null to 5, 255 to 254, 16 to 15, 2 to 1)) {
            val (response, sent) = setup.passed(received)
            assertEquals("ok", response.payloadAsText())
            assertEquals(expected, sent, "$received")
        }
        // "MUST NOT be forwarded if the Hop-Limit option is decremented to 0", and the 5.08 names the proxy (§4).
        val (response, sent) = setup.passed(1)
        assertEquals(CoapCode.HOP_LIMIT_REACHED, response.code)
        assertEquals("gateway", response.payloadAsText())
        assertEquals(null, sent)
        assertEquals(1, setup.stack.events.count { it is EndpointEvent.ProxyLoop })
    }

    /** §3: 0 and values above 255 "MUST be rejected", by a proxy's server for requests of its own resources too. */
    @Test
    fun rfc8768Section3ValuesOutOfRangeAreRejected() = runTest {
        val setup = proxied(routes = { resource("own") { get { CoapResponse.content("mine") } } })
        val raw = setup.raw()
        for (value in listOf(byteArrayOf(), byteArrayOf(0), byteArrayOf(1, 0), byteArrayOf(0, 16), ByteArray(8))) {
            val option = CoapOption(CoapOptions.HOP_LIMIT.number, value)
            for (own in listOf(true, false)) {
                val response = raw.ask {
                    options { add(option).apply { if (own) uriPath("own") else proxyUri("coap://10.20.0.7/") } }
                }
                assertEquals(CoapCode.BAD_REQUEST, response.code, "${value.toList()} $own")
            }
        }
        assertEquals("mine", raw.ask { options { uriPath("own").hopLimit(1) } }.payloadAsText())
        assertTrue(setup.reached.isEmpty())
    }

    /**
     * §4: requests that go round in a circle end with a 5.08 that has the names of the proxies on the way. A kcoap
     * proxy asks servers and not other proxies, so a server that is a client of the same proxy closes the circle here.
     */
    @Test
    fun rfc8768Section4AForwardingLoopEnds() = runTest {
        val setup = proxied()
        val back = setup.client(Endpoint.Udp("10.20.0.7", 61001)) { requestTimeout = LONG }
        var rounds = 0
        setup.origin {
            resource("r") {
                get {
                    rounds++
                    val left = assertNotNull(options.hopLimit)
                    val again = CoapRequest.Builder(CoapCode.GET, CoapUri.parse("coap://10.20.0.7/r")).apply {
                        options { hopLimit(left) }
                    }
                    back.request(again.build())
                }
            }
        }
        val response = setup.client { requestTimeout = LONG }.get("coap://10.20.0.7/r")
        assertEquals(8, rounds, "one client, the server, has eight requests with one origin at most")
        assertEquals(CoapCode.SERVICE_UNAVAILABLE, response.code)
        setup.assertIdle()
    }

    @Test
    fun rfc8768Section4ANameIsPutInFrontOfThoseOfOtherProxies() = runTest {
        val setup = proxied()
        var names = "second third"
        setup.scriptedOrigin {
            CoapMessage.response(it, CoapCode.HOP_LIMIT_REACHED) { payload = names.encodeToByteArray() }
        }
        assertEquals("gateway second third", setup.client().get("coap://10.20.0.7/").payloadAsText())
        names = "second gateway"
        val response = setup.client().get("coap://10.20.0.7/")
        assertEquals(CoapCode.BAD_GATEWAY, response.code)
        assertTrue("gateway" !in response.payloadAsText())
    }

    /** Without a name of its own a proxy makes up one, so that no two are alike and none says what it runs on. */
    @Test
    fun aProxyWithoutANameMakesUpOne() = runTest {
        val names = List(2) {
            val setup = proxied {
                name = null
                verifiesClientAddresses = false
            }
            setup.passed(1).first.payloadAsText()
        }
        assertTrue(names.all { Regex("proxy-[0-9a-f]{8}").matches(it) }, "$names")
        assertEquals(2, names.toSet().size)
    }
}
