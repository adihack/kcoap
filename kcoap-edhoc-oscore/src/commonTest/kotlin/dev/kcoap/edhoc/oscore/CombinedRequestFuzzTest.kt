package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.ConnectionIdentifier
import dev.kcoap.edhoc.EdhocException
import dev.kcoap.oscore.OscoreOptionValue
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.testkit.ByteMutator
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.test.runTest
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * What an EDHOC server reads before it knows its peer: the payload of a request to the EDHOC resource (RFC 9528
 * Appendix A.2.1), and the EDHOC + OSCORE request (RFC 9668 §3.2), whose payload is two messages one after the other.
 */
class CombinedRequestFuzzTest {
    private val crypto = DefaultCryptoBackend()
    private val peer = Endpoint.Udp("192.0.2.1", 5683)
    private val resource = CoapUri.parse("coap://192.0.2.100/.well-known/edhoc")

    /** What is read of a payload is all there is in it, and in its only encoding: put together again it is the same. */
    @Test
    fun rfc9528AppendixA_2_1PayloadsSplitInOneWay() {
        val random = Random(0x9668)
        val message = ByteArray(20) { it.toByte() }
        val seeds = listOf(byteArrayOf(0x18), byteArrayOf(5), byteArrayOf(), ByteArray(24) { 7 })
            .map { EdhocOverCoap.continuationRequest(resource, ConnectionIdentifier(it), message).payload } +
            EdhocOverCoap.message1Request(resource, message).payload
        var accepted = 0
        repeat(5_000) { round ->
            val input = ByteMutator.mutate(seeds[round % seeds.size], random)
            val parsed = try {
                EdhocOverCoap.parseRequest(input)
            } catch (_: EdhocException) {
                return@repeat
            } catch (e: Throwable) {
                fail("Unexpected ${e::class.simpleName} for ${input.toHex()}: $e")
            }
            accepted++
            val again = when (parsed) {
                is EdhocOverCoap.ServerRequest.NewSession -> EdhocOverCoap.message1Request(resource, parsed.message1)
                is EdhocOverCoap.ServerRequest.Continuation ->
                    EdhocOverCoap.continuationRequest(resource, parsed.responderId, parsed.message)
            }
            assertContentEquals(input, again.payload)
        }
        assertTrue(accepted in 500..4_900, "both kinds are covered: $accepted accepted")
    }

    /**
     * RFC 9668 §3.3.1: a combined request that was changed on its way is refused in the one documented way, whatever
     * was changed. It leaves a context behind only when message_3 in it was the genuine one, and then the genuine
     * request still arrives; and nothing that verifies has other content than the client gave it.
     */
    @Test
    fun rfc9668Section3_3_1ChangedCombinedRequestsAreRefusedCleanly() = runTest {
        val random = Random(0x9669)
        val peers = Peers.staticDiffieHellman(crypto)
        val request = CoapMessage.request(CoapCode.PUT) {
            options { uriPath("lights") }
            payload("on")
        }
        val outcomes = mutableMapOf<String, Int>()
        repeat(240) { round ->
            val contexts = CountingContexts()
            val server = EdhocServer(peers.responderConfig(), crypto, contexts)
            val security = CombinedRequestServer(server, OscoreServer(contexts))
            val handshake = EdhocClientHandshake(peers.initiatorConfig(), crypto, resource) {
                server.handle(it.payload, peer, it.options.echo)
            }
            val genuine = assertNotNull(handshake.runCombined().security.protectRequest(request, peer)).message
            val forged = genuine.toBuilder().apply {
                when (round % 4) {
                    0 -> payload = ByteMutator.mutate(genuine.payload, random)
                    // Only what follows message_3, whose length is that of the byte string the payload starts with.
                    1 -> payload = genuine.payload.copyOf().also {
                        it[it.size - 1 - random.nextInt(8)] = random.nextInt(256).toByte()
                    }
                    2 -> options { oscore(ByteMutator.mutate(genuine.options.oscore!!, random)) }
                    else -> options { remove(EDHOC_OPTION) }
                }
            }.build()

            val verified = unprotect(security, forged, "round $round")
            if (verified != null) assertGenuine(verified)
            val hadContext = contexts.added == 1
            val later = unprotect(security, genuine, "the genuine request of round $round")
            if (later != null) assertGenuine(later)
            val outcome = when {
                // Nothing that matters was changed, so the genuine request is the copy.
                verified != null -> "accepted".also { assertEquals(null, later, "accepted twice in round $round") }
                hadContext -> "refused with a context".also { assertNotNull(later, "round $round lost its request") }
                // A wrong 'kid' leaves the session alone; a wrong message_3 ends it.
                later != null -> "refused, session kept"
                else -> "refused, session ended".also { assertEquals(0, contexts.added, "round $round") }
            }
            outcomes[outcome] = (outcomes[outcome] ?: 0) + 1
            assertTrue(contexts.added <= 1, "one session, one context")
            assertEquals(0, server.pendingSessions() * contexts.added, "a session that has its context waits no longer")
        }
        assertEquals(4, outcomes.size, "every outcome is covered: $outcomes")
    }

    /**
     * RFC 9668 §3.3.1 step 1: a payload that does not start with EDHOC_MSG_3 is malformed. That is found before the
     * session is touched, which has one try only, so somebody who merely saw C_R cannot end it this way.
     */
    @Test
    fun rfc9668Section3_3_1APayloadWithoutMessage3LeavesTheSessionWaiting() = runTest {
        val contexts = CountingContexts()
        val peers = Peers.staticDiffieHellman(crypto)
        val server = EdhocServer(peers.responderConfig(), crypto, contexts)
        val security = CombinedRequestServer(server, OscoreServer(contexts))
        val handshake = EdhocClientHandshake(peers.initiatorConfig(), crypto, resource) {
            server.handle(it.payload, peer, it.options.echo)
        }
        val genuine = assertNotNull(
            handshake.runCombined().security.protectRequest(CoapMessage.request(CoapCode.GET), peer),
        ).message
        // An integer, a text string, an array, null, a byte string without its content, and nothing after message_3.
        val starts = listOf("05", "6161", "8101", "f6", "58ff", "4101").map { it.hexToBytes() }
        for (start in starts) {
            val rest = if (start.size == 2 && start[0] == 0x41.toByte()) ByteArray(0) else genuine.payload
            val forged = genuine.toBuilder().apply { payload = start + rest }.build()
            val refused = assertFailsWith<MessageSecurityException>(start.toHex()) {
                security.unprotectRequest(forged, peer)
            }
            assertEquals(CoapCode.BAD_REQUEST, refused.responseCode, start.toHex())
            assertEquals(1, server.pendingSessions(), start.toHex())
        }
        assertNotNull(security.unprotectRequest(genuine, peer))
    }

    /**
     * RFC 9668 §3.3.1 step 3: a repeated request is taken for the one that completed the session by its whole name,
     * 'kid' and 'kid context'. One that names another context gets the answer of EDHOC, not that of OSCORE.
     */
    @Test
    fun rfc9668Section3_3_1ARepeatedRequestNamesTheContextOfItsSession() = runTest {
        val contexts = CountingContexts()
        val peers = Peers.staticDiffieHellman(crypto)
        val server = EdhocServer(peers.responderConfig(), crypto, contexts)
        val security = CombinedRequestServer(server, OscoreServer(contexts))
        val handshake = EdhocClientHandshake(peers.initiatorConfig(), crypto, resource) {
            server.handle(it.payload, peer, it.options.echo)
        }
        val genuine = assertNotNull(
            handshake.runCombined().security.protectRequest(CoapMessage.request(CoapCode.GET), peer),
        ).message
        assertNotNull(security.unprotectRequest(genuine, peer))

        val option = OscoreOptionValue.decode(assertNotNull(genuine.options.oscore))
        for ((kidContext, isEdhocError) in listOf(null to false, byteArrayOf(1) to true)) {
            val value = OscoreOptionValue(option.partialIv, option.kid, kidContext).encode()
            val repeated = genuine.toBuilder().apply { options { oscore(value) } }.build()
            val refused = assertFailsWith<MessageSecurityException> { security.unprotectRequest(repeated, peer) }
            assertEquals(isEdhocError, refused.contentFormat == ContentFormat.EDHOC_CBOR_SEQ, "${kidContext?.toHex()}")
        }
    }

    private suspend fun unprotect(
        security: CombinedRequestServer, request: CoapMessage, label: String,
    ): UnprotectedRequest? = try {
        security.unprotectRequest(request, peer)
    } catch (_: MessageSecurityException) {
        null
    } catch (e: Throwable) {
        fail("$label: unexpected ${e::class.simpleName}: $e")
    }

    private fun assertGenuine(request: UnprotectedRequest) {
        assertEquals(CoapCode.PUT, request.message.code)
        assertEquals("/lights", request.message.options.path)
        assertEquals("on", request.message.payload.decodeToString())
    }

    private companion object {
        /** RFC 9668 §3.1. */
        const val EDHOC_OPTION = 21
    }
}
