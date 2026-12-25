package dev.kcoap.coap.stack

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.CoapOption
import dev.kcoap.coap.SimpleProtected
import dev.kcoap.coap.StackFixture
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runTest

/**
 * When the client side of an endpoint acknowledges a separate response and when it resets it: only after
 * the response was verified and its critical options checked (RFC 7252 §5.4.1, RFC 8613 §8.4). The server
 * is a [RawPeer] that answers with whatever the test builds, on virtual time.
 */
class ResponseAcknowledgementTest {
    private fun get(path: String = "x"): CoapMessage = CoapMessage.request(CoapCode.GET) { options { uriPath(path) } }

    /** Option 9999: odd, so critical (RFC 7252 §5.4.1), and unknown to the client. */
    private val unknownCritical = CoapOption(9999, byteArrayOf(1))

    private fun StackFixture.sentBy(endpoint: CoapEndpoint, type: CoapMessageType): List<CoapMessage> =
        sentBy(endpoint).filter { it.type == type }

    /** Message security that sends requests as they are and verifies responses with [verify]. */
    private fun verifying(verify: suspend (CoapMessage) -> CoapMessage) = object : ClientMessageSecurity {
        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest = object : SimpleProtected {
            override val message: CoapMessage = request

            override suspend fun unprotectResponse(response: CoapMessage) = ResponseVerification.Verified(verify(response))
        }
    }

    @Test
    fun rfc7252Section5_4_1AConfirmableSeparateResponseWithAnUnknownCriticalOptionGetsAReset() = runTest {
        val fixture = StackFixture(this)
        val peer = RawPeer(fixture.transport())
        val client = fixture.client()
        val pending = async { runCatching { client.get(peer.uri("/x")) } }
        val request = peer.receive()
        peer.send(CoapMessage.empty(CoapMessageType.ACK, request.messageId))
        val response = peer.response(request, CoapMessageType.CON, "x") { options { add(unknownCritical) } }
        peer.send(response)

        val error = assertIs<CoapException>(pending.await().exceptionOrNull())
        assertEquals(CoapException.Reason.BAD_RESPONSE, error.reason)
        assertEquals("Response with unrecognized critical options 9999", error.message)
        val reset = assertNotNull(fixture.sentBy(client.endpoint, CoapMessageType.RST).singleOrNull())
        assertEquals(response.messageId, reset.messageId)
        assertEquals(emptyList(), fixture.sentBy(client.endpoint, CoapMessageType.ACK), "never acknowledged")
        val rejected = fixture.events.filterIsInstance<EndpointEvent.MessageRejected>().single { it.messageId == response.messageId }
        assertEquals(EndpointEvent.MessageRejected.Reason.UNRECOGNIZED_CRITICAL_OPTION, rejected.reason)
        assertEquals("Response with unrecognized critical options 9999", rejected.detail)

        // §4.5: the peer's retransmission is a duplicate and gets the same Reset.
        peer.send(response)
        delay(1.seconds)
        assertEquals(listOf(response.messageId, response.messageId), fixture.sentBy(client.endpoint, CoapMessageType.RST).map { it.messageId })
        assertEquals(0, client.endpoint.exchangeCount())
    }

    @Test
    fun rfc7252Section5_4_1ANonConfirmableResponseWithAnUnknownCriticalOptionIsRejected() = runTest {
        val fixture = StackFixture(this)
        val peer = RawPeer(fixture.transport())
        val client = fixture.client()
        val pending = async {
            runCatching { client.get(peer.uri("/x")) { nonConfirmable() } }
        }
        val request = peer.receive()
        val response = peer.response(request, CoapMessageType.NON, "x") { options { add(unknownCritical) } }
        peer.send(response)

        assertEquals(CoapException.Reason.BAD_RESPONSE, assertIs<CoapException>(pending.await().exceptionOrNull()).reason)
        assertEquals(listOf(response.messageId), fixture.sentBy(client.endpoint, CoapMessageType.RST).map { it.messageId })
    }

    @Test
    fun rfc7252Section5_4_1ASeparateResponseIsAnsweredOnlyAfterVerification() = runTest {
        val fixture = StackFixture(this)
        val peer = RawPeer(fixture.transport())
        val endpoint = fixture.endpoint()
        var acknowledgedBeforeVerification: Boolean? = null
        val security = verifying { response ->
            acknowledgedBeforeVerification = fixture.sentBy(endpoint, CoapMessageType.ACK).any { it.messageId == response.messageId }
            response
        }

        val exchange = endpoint.openExchange(peer.address, get(), true, security)
        val request = peer.receive()
        peer.send(CoapMessage.empty(CoapMessageType.ACK, request.messageId))
        val response = peer.response(request, CoapMessageType.CON, "verified")
        peer.send(response)

        assertEquals("verified", endpoint.awaitResponse(exchange, 10.seconds).payloadAsText())
        assertEquals(false, acknowledgedBeforeVerification)
        assertEquals(listOf(response.messageId), fixture.sentBy(endpoint, CoapMessageType.ACK).map { it.messageId })
    }

    @Test
    fun rfc7252Section5_4_1NoTimerAcknowledgesAResponseWhileItIsVerified() = runTest {
        val fixture = StackFixture(this)
        val peer = RawPeer(fixture.transport())
        // The Empty ACK of a slow request is due after 1 s; verifying the response takes 4 s.
        val endpoint = fixture.endpoint(fixture.endpointConfig(separateResponseDelay = 1.seconds))
        val security = verifying { response ->
            delay(4.seconds)
            response
        }

        val exchange = endpoint.openExchange(peer.address, get(), true, security)
        val request = peer.receive()
        peer.send(CoapMessage.empty(CoapMessageType.ACK, request.messageId))
        val response = peer.response(request, CoapMessageType.CON, "x") { options { add(unknownCritical) } }
        peer.send(response)

        val error = assertFailsWith<CoapException> { endpoint.awaitResponse(exchange, 10.seconds) }
        assertEquals(CoapException.Reason.BAD_RESPONSE, error.reason)
        assertEquals(4.seconds, fixture.now)
        assertEquals(listOf(response.messageId), fixture.sentBy(endpoint, CoapMessageType.RST).map { it.messageId })
        assertEquals(emptyList(), fixture.sentBy(endpoint, CoapMessageType.ACK), "never acknowledged")
    }

    @Test
    fun rfc7252Section5_2_2ASlowlyVerifiedResponseIsAcknowledgedOnlyOnce() = runTest {
        val fixture = StackFixture(this)
        val peer = RawPeer(fixture.transport())
        val endpoint = fixture.endpoint(fixture.endpointConfig(separateResponseDelay = Duration.ZERO))
        val security = verifying { response ->
            delay(4.seconds)
            response
        }

        val exchange = endpoint.openExchange(peer.address, get(), true, security)
        val request = peer.receive()
        peer.send(CoapMessage.empty(CoapMessageType.ACK, request.messageId))
        val response = peer.response(request, CoapMessageType.CON, "slow")
        peer.send(response)

        assertEquals("slow", endpoint.awaitResponse(exchange, 10.seconds).payloadAsText())
        val acks = fixture.traffic.filter { it.from == fixture.address(endpoint) && it.message?.type == CoapMessageType.ACK }
        assertEquals(listOf(response.messageId), acks.map { it.message?.messageId })
        assertEquals(listOf(4.seconds), acks.map { it.at }, "acknowledged after verification, not by the timer")
        assertEquals(emptyList(), fixture.sentBy(endpoint, CoapMessageType.RST))
    }

    @Test
    fun aResponseWhoseVerificationFailsUnexpectedlyIsStillAcknowledged() = runTest {
        val fixture = StackFixture(this)
        val peer = RawPeer(fixture.transport())
        val endpoint = fixture.endpoint()
        val security = verifying { response ->
            check(response.payloadAsText() != "broken") { "a bug in the message security" }
            response
        }

        val exchange = endpoint.openExchange(peer.address, get(), true, security)
        val request = peer.receive()
        peer.send(CoapMessage.empty(CoapMessageType.ACK, request.messageId))
        val broken = peer.response(request, CoapMessageType.CON, "broken")
        peer.send(broken)
        delay(1.seconds)
        assertEquals(listOf(broken.messageId), fixture.sentBy(endpoint, CoapMessageType.ACK).map { it.messageId })
        assertTrue(exchange.isOpen, "the response is dropped")

        val genuine = peer.response(request, CoapMessageType.CON, "genuine")
        peer.send(genuine)
        assertEquals("genuine", endpoint.awaitResponse(exchange, 10.seconds).payloadAsText())
        assertEquals(emptyList(), fixture.sentBy(endpoint, CoapMessageType.RST))
        // §4.5: the peer's retransmission of the broken one is a duplicate and gets the same ACK.
        peer.send(broken)
        delay(1.seconds)
        assertEquals(listOf(broken.messageId, genuine.messageId, broken.messageId), fixture.sentBy(endpoint, CoapMessageType.ACK).map { it.messageId })
    }

    /**
     * A failure while a response is handed on, after it was verified, leaves it answered as well: unanswered, its
     * retransmissions would be taken for duplicates of a message still being processed and get no reply, until the
     * peer gives up (and, for a notification, removes the observer, RFC 7641 §4.5).
     */
    @Test
    fun aResponseWhoseHandlingFailsUnexpectedlyIsStillAcknowledged() = runTest {
        val fixture = StackFixture(this)
        val peer = RawPeer(fixture.transport())
        val endpoint = fixture.endpoint()
        // A bug in the message security: it hands on a request as the unverified response, which no
        // CoapException can carry, so ending the exchange with it fails.
        val security = object : ClientMessageSecurity {
            override suspend fun protectRequest(
                request: CoapMessage,
                peer: Endpoint,
                maxMessageSize: Int,
            ): ProtectedRequest = object : SimpleProtected {
                override val message: CoapMessage = request

                override suspend fun unprotectResponse(response: CoapMessage) = ResponseVerification.Unverified(get(), "broken")
            }
        }

        endpoint.openExchange(peer.address, get(), true, security)
        val request = peer.receive()
        peer.send(CoapMessage.empty(CoapMessageType.ACK, request.messageId))
        val response = peer.response(request, CoapMessageType.CON, "x")
        peer.send(response)
        delay(1.seconds)
        assertEquals(listOf(response.messageId), fixture.sentBy(endpoint, CoapMessageType.ACK).map { it.messageId })

        // §4.5: the peer's retransmission is a duplicate and gets the same ACK.
        peer.send(response)
        delay(1.seconds)
        assertEquals(listOf(response.messageId, response.messageId), fixture.sentBy(endpoint, CoapMessageType.ACK).map { it.messageId })
        assertEquals(emptyList(), fixture.sentBy(endpoint, CoapMessageType.RST))
    }

    @Test
    fun rfc8613Section8_4AConfirmableRequestKeepsRetransmittingAfterAForgedResponse() = runTest {
        val fixture = StackFixture(this)
        val peer = RawPeer(fixture.transport())
        val endpoint = fixture.endpoint()
        val security = verifying { response ->
            if (response.payloadAsText() == "forged") throw MessageSecurityException("forged")
            response
        }

        val exchange = endpoint.openExchange(peer.address, get(), true, security)
        val request = peer.receive()
        // No ACK: a forged response is all that arrives, and it must not stand in for one (RFC 7252 §5.2.2).
        val forged = peer.response(request, CoapMessageType.CON, "forged")
        peer.send(forged)
        delay(endpoint.parameters.ackTimeout * endpoint.parameters.ackRandomFactor + 500.milliseconds)
        val requests = fixture.sentBy(endpoint, CoapMessageType.CON)
        assertEquals(listOf(request.messageId, request.messageId), requests.map { it.messageId }, "the request was retransmitted")
        assertTrue(exchange.isOpen)

        val genuine = peer.response(request, CoapMessageType.CON, "genuine")
        peer.send(genuine)
        assertEquals("genuine", endpoint.awaitResponse(exchange, 10.seconds).payloadAsText())
        delay(endpoint.parameters.maxTransmitWait)
        assertEquals(2, fixture.sentBy(endpoint, CoapMessageType.CON).size, "the genuine response ended the retransmission")
        assertEquals(listOf(forged.messageId, genuine.messageId), fixture.sentBy(endpoint, CoapMessageType.ACK).map { it.messageId })
    }

    @Test
    fun rfc8613Section8_4ASeparateResponseThatFailsVerificationIsAcknowledgedAndDropped() = runTest {
        val fixture = StackFixture(this)
        val peer = RawPeer(fixture.transport())
        val endpoint = fixture.endpoint()
        val security = verifying { response ->
            if (response.payloadAsText() == "forged") throw MessageSecurityException("forged")
            response
        }

        val exchange = endpoint.openExchange(peer.address, get(), false, security)
        val request = peer.receive()
        val forged = peer.response(request, CoapMessageType.CON, "forged")
        val genuine = peer.response(request, CoapMessageType.CON, "genuine")
        peer.send(forged)
        delay(1.seconds)
        assertTrue(exchange.isOpen, "the forged response neither answers nor ends the request")
        assertEquals(true, (exchange.delivery as? Transmission)?.occupiesSlot, "nor frees its NSTART slot")
        peer.send(genuine)

        assertEquals("genuine", endpoint.awaitResponse(exchange, 10.seconds).payloadAsText())
        // An ACK says only that the message arrived; a Reset would cancel an observation (RFC 8613 §8.4.2).
        assertEquals(listOf(forged.messageId, genuine.messageId), fixture.sentBy(endpoint, CoapMessageType.ACK).map { it.messageId })
        assertEquals(emptyList(), fixture.sentBy(endpoint, CoapMessageType.RST))
    }

    @Test
    fun rfc7641Section3_6ANotificationWithAnUnknownCriticalOptionIsResetAndEndsTheObservation() = runTest {
        val fixture = StackFixture(this)
        val peer = RawPeer(fixture.transport())
        val client = fixture.client()
        val received = mutableListOf<String>()
        val observing = async {
            runCatching { client.observe(peer.uri("/obs")).collect { received += it.payloadAsText() } }
        }
        val registration = peer.receive()
        assertEquals(0L, registration.options.observe)
        peer.send(
            CoapMessage.response(registration, CoapCode.CONTENT) {
                type = CoapMessageType.ACK
                messageId = registration.messageId
                options { observe(1) }
                payload("1")
            },
        )
        val notification = peer.response(registration, CoapMessageType.CON, "2") {
            options {
                observe(2)
                add(unknownCritical)
            }
        }
        peer.send(notification)

        val error = assertIs<CoapException>(observing.await().exceptionOrNull())
        assertEquals(CoapException.Reason.BAD_RESPONSE, error.reason)
        assertEquals(listOf("1"), received)
        assertEquals(listOf(notification.messageId), fixture.sentBy(client.endpoint, CoapMessageType.RST).map { it.messageId })
        assertEquals(0, client.endpoint.exchangeCount(), "the endpoint ended the observation's exchange")
        delay(10.seconds)
        assertEquals(listOf(registration.messageId), fixture.sentBy(client.endpoint).filter { it.isRequest }.map { it.messageId }, "the Reset deregistered; no GET with Observe 1 follows")
    }
}
