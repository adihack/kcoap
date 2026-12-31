package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.stack.EndpointEvent
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

/**
 * Over UDP a source address may be forged, and a proxy would send what a forger asks for to its servers, and their
 * answers to the victim. So the client shows first that it receives at its address (RFC 9175 §2.3, §2.6).
 */
class ProxyAddressCheckTest {
    @Test
    fun rfc9175Section2_3NothingLeavesBeforeTheClientShowedItsAddress() = runTest {
        val setup = proxied { }
        setup.origin { resource("r") { get { CoapResponse.content("ok") } } }
        val raw = setup.raw()
        val challenge = raw.ask { options { proxyUri("coap://10.20.0.7/r") } }
        assertEquals(CoapCode.UNAUTHORIZED, challenge.code)
        assertEquals(0, challenge.options.maxAge)
        assertTrue(setup.reached.isEmpty())
        val reported = setup.stack.events.filterIsInstance<EndpointEvent.LimitReached>().map { it.limit }
        assertEquals(listOf(EndpointEvent.LimitReached.Limit.AMPLIFICATION_FACTOR), reported)
        val echo = assertNotNull(challenge.options.echo)

        // A value for another address opens nothing (§2.3).
        val other = setup.raw()
        val answer = other.ask { options { proxyUri("coap://10.20.0.7/r").echo(echo) } }
        assertEquals(CoapCode.UNAUTHORIZED, answer.code)
        assertTrue(setup.reached.isEmpty())

        assertEquals("ok", raw.ask { options { proxyUri("coap://10.20.0.7/r").echo(echo) } }.payloadAsText())
        assertNull(setup.forwarded.single().options.echo, "the proxy's own value ends at the proxy")
        // The address is known for a while, and the client may go on sending the value.
        assertEquals("ok", raw.ask { options { proxyUri("coap://10.20.0.7/r") } }.payloadAsText())
        assertEquals("ok", raw.ask { options { proxyUri("coap://10.20.0.7/r").echo(echo) } }.payloadAsText())
        assertTrue(setup.forwarded.none { it.options.echo != null })
        setup.assertIdle()
    }

    /** kcoap's client answers by itself, and only once. */
    @Test
    fun theClientsProxySettingWorksWithTheCheck() = runTest {
        val setup = proxied { }
        setup.origin { resource("r") { put { CoapResponse.content(payload) } } }
        val client = setup.client()
        val body = ByteArray(5000) { it.toByte() }
        assertContentEquals(body, client.put("coap://10.20.0.7/r", body).payload)
        assertContentEquals(body, client.put("coap://10.20.0.7/r", body).payload)
        val challenges =
            setup.stack.traffic.count { it.from == ProxyFixture.PROXY && it.message?.code == CoapCode.UNAUTHORIZED }
        assertEquals(1, challenges)
    }

    /**
     * An update that wants no answer gets there as well (RFC 7967 §2.1): the client that sent it takes the proxy's
     * question, though its call is over, and sends the update again. The address has to be shown once in an hour.
     */
    @Test
    fun updatesWithoutAnAnswerPassTheCheckToo() = runTest {
        for (isConfirmable in listOf(true, false)) {
            val setup = proxied { }
            val received = mutableListOf<String>()
            setup.origin {
                resource("r") {
                    put {
                        received += payloadAsText()
                        CoapResponse.changed()
                    }
                }
            }
            val client = setup.client()
            repeat(14) {
                val update = CoapRequest.Builder(CoapCode.PUT, CoapUri.parse("coap://10.20.0.7/r")).payload("$it")
                update.isConfirmable = isConfirmable
                val before = setup.stack.now
                assertNull(client.send(update.build()))
                if (!isConfirmable) assertEquals(before, setup.stack.now, "it waits for nothing")
                delay(10.minutes)
            }
            assertEquals(List(14) { "$it" }, received)
            assertEquals(0, client.endpoint.stats().exchanges)
            setup.assertIdle()
        }
    }

    /** What may not be reached is said at once: it costs the servers nothing, and is no larger than the request. */
    @Test
    fun aRefusalNeedsNoCheck() = runTest {
        val setup = proxied { }
        val response =
            setup.raw().ask { options { proxyUri("coap://192.0.2.99/a/path/that/is/rather/long/to/ask/for") } }
        assertEquals(CoapCode.PROXYING_NOT_SUPPORTED, response.code)
    }

    /** RFC 9175 §2.3: the servers ask for their own Echo values, which are for the client to return. */
    @Test
    fun theServersOwnChallengeReachesTheClient() = runTest {
        val setup = proxied { }
        setup.scriptedOrigin { request ->
            if (request.options.echo?.decodeToString() == "server") {
                CoapMessage.response(request, CoapCode.CONTENT) { payload = "fresh".encodeToByteArray() }
            } else {
                CoapMessage.response(request, CoapCode.UNAUTHORIZED) { options { echo("server".encodeToByteArray()) } }
            }
        }
        val raw = setup.raw()
        val own = assertNotNull(raw.ask { options { proxyUri("coap://10.20.0.7/") } }.options.echo)
        val servers = raw.ask { options { proxyUri("coap://10.20.0.7/").echo(own) } }.options.echo
        assertContentEquals("server".encodeToByteArray(), servers)
        assertEquals("fresh", raw.ask { options { proxyUri("coap://10.20.0.7/").echo(servers!!) } }.payloadAsText())
    }

    /** Such a client would not see a challenge, so it is told in spite of its No-Response. */
    @Test
    fun theChallengeIgnoresNoResponse() = runTest {
        val setup = proxied { }
        val response = setup.raw().ask(CoapCode.PUT) { options { proxyUri("coap://10.20.0.7/").noResponse(26) } }
        assertEquals(CoapCode.UNAUTHORIZED, response.code)
        assertTrue(setup.reached.isEmpty())
    }

    /**
     * An OSCORE client could not tell a forged challenge from one of the proxy's, and its server checks for itself,
     * so its messages go on, with the few places that unverified clients share. Its answer is one the server gave to
     * a holder of the key.
     */
    @Test
    fun protectedMessagesGoOnWithoutAChallenge() = runTest {
        val setup = proxied { }
        setup.origin(config = CoapServerConfig(security = ServerSide())) {
            resource("r") { get { CoapResponse.content("ok") } }
        }
        val client = setup.client { security = ClientSide() }
        assertEquals("ok", client.get("coap://10.20.0.7/r").payloadAsText())
        assertTrue(setup.stack.traffic.none { it.message?.options?.echo != null })
        assertEquals(CoapCode.POST, setup.forwarded.single().code)
    }

    /**
     * Nor is the answer to a protected message held back for one: it is protected too, or an error of a few bytes, and
     * the client could do nothing with an unprotected 4.01 (RFC 8613 §8.2).
     */
    @Test
    fun aLargeAnswerToAProtectedMessageIsNotHeldBack() = runTest {
        val setup = proxied(
            serverConfig = {
                CoapServerConfig(amplification = AmplificationPolicy.ALL_RESPONSES, amplificationFactor = 1, proxy = it)
            },
        ) { }
        setup.origin(config = CoapServerConfig(security = ServerSide())) {
            resource("big") { get { CoapResponse.content(ByteArray(900)) } }
        }
        assertEquals(900, setup.client { security = ClientSide() }.get("coap://10.20.0.7/big").payloadSize)
        assertTrue(setup.stack.traffic.none { it.message?.code == CoapCode.UNAUTHORIZED })
    }

    /** With a server's own amplification check on as well, a client is asked once and not twice. */
    @Test
    fun oneCheckIsEnough() = runTest {
        val setup = proxied(
            serverConfig = {
                CoapServerConfig(amplification = AmplificationPolicy.ALL_RESPONSES, amplificationFactor = 1, proxy = it)
            },
        ) { }
        setup.origin { resource("big") { get { CoapResponse.content(ByteArray(900)) } } }
        assertEquals(900, setup.client().get("coap://10.20.0.7/big").payloadSize)
        runCurrent()
        assertEquals(1, setup.stack.traffic.count { it.message?.code == CoapCode.UNAUTHORIZED })
        assertEquals(1, setup.forwarded.size)
        assertEquals(CoapClientConfig.Default.echoRetry, true)
    }
}
