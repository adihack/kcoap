package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocPeerErrorException
import dev.kcoap.log.LoggerFactory
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The attempts of [CombinedRequestSecurity] to bring message_3 to the server (RFC 9668 §3.2): what ends one, and what
 * an answer to it proves. A client that takes message_3 for processed when it is not sends requests that nobody can
 * read, and one that lets go of an attempt that is still under way sends message_3 twice.
 */
class CombinedRequestAttemptsTest {
    private val peer = Endpoint.Udp("192.0.2.7", 5683)
    private val message3 = byteArrayOf(0x58, 90) + ByteArray(90) { 7 }
    private val noSession = EdhocError.unspecified("No session")

    /** Marks a request instead of protecting it. */
    private object Marking : ClientMessageSecurity {
        override suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean) = true

        override suspend fun protectRequest(
            request: CoapMessage, peer: Endpoint, maxMessageSize: Int,
        ): ProtectedRequest = object : ProtectedRequest {
            override val message = request.toBuilder().options { oscore(byteArrayOf(0x09, 0x01, 0x05)) }.build()

            override suspend fun unprotectResponse(response: CoapMessage): ResponseVerification =
                ResponseVerification.Unverified(response, "nothing is protected here")

            override suspend fun protectInSameContext(request: CoapMessage, maxMessageSize: Int) = null

            override suspend fun onExchangeEnded() {}
        }
    }

    private fun request(size: Int = 0) = CoapMessage.request(CoapCode.POST) {
        token = byteArrayOf(1)
        payload = ByteArray(size)
    }

    /** Too large to take message_3 along, so that it goes ahead alone. */
    private suspend fun CombinedRequestSecurity.protectLarge(): ProtectedRequest? =
        protectRequest(request(size = 1_100), peer, maxMessageSize = 1_152)

    private fun combined(sendAlone: suspend (ByteArray) -> CoapResponse) =
        CombinedRequestSecurity(Marking, message3, LoggerFactory.Global, edhocPath = null, sendAlone)

    /** RFC 9528 §6: the first answer is about message_3 itself, with code 1 too: the server did not accept it. */
    @Test
    fun rfc9528Section6AnErrorToTheFirstMessage3IsNotTakenForALostSession() = runTest {
        for (isServerError in listOf(false, true)) {
            val security = combined { EdhocOverCoap.errorResponse(noSession.encode(), isServerError) }
            val failure = assertFailsWith<EdhocPeerErrorException> { security.protectLarge() }
            assertEquals(noSession, failure.error)
            assertEquals(isServerError, failure.isTransient)
            assertTrue(security.isMessage3Pending())
        }
    }

    /** Once message_3 may have arrived, code 1 says that its session is over. Every other code says something else. */
    @Test
    fun rfc9528Section6OnlyAnUnspecifiedErrorToARepeatedMessage3SaysThatItArrived() = runTest {
        var answer = EdhocError.unknownCredentialReferenced()
        val security = combined { EdhocOverCoap.errorResponse(answer.encode()) }
        val lost = assertNotNull(security.protectRequest(request(), peer))
        assertTrue(lost.message.options.edhoc)
        lost.onExchangeEnded()

        assertEquals(answer, assertFailsWith<EdhocPeerErrorException> { security.protectLarge() }.error)
        assertTrue(security.isMessage3Pending())
        answer = noSession
        assertFalse(assertNotNull(security.protectLarge()).message.options.edhoc)
        assertFalse(security.isMessage3Pending())
    }

    /** A request that ends after its time was up ends its own attempt, not the one that took over. */
    @Test
    fun aRequestThatEndsLateLeavesTheNextAttemptAlone() = runTest {
        val security = CombinedRequestSecurity(Marking, message3)
        val first = assertNotNull(security.protectRequest(request(), peer))
        val second = async { assertNotNull(security.protectRequest(request(), peer)) }
        delay(94.seconds)
        assertTrue(second.await().message.options.edhoc, "after MAX_TRANSMIT_WAIT")

        first.onExchangeEnded()
        val third = async { assertNotNull(security.protectRequest(request(), peer)) }
        runCurrent()
        assertFalse(third.isCompleted, "the second request is under way with message_3")
        second.await().onExchangeEnded()
        assertTrue(third.await().message.options.edhoc)
    }

    /** A request that the layer below sends as it is brings no message_3, and the next one need not wait for it. */
    @Test
    fun aRequestThatGoesUnprotectedHoldsNobody() = runTest {
        var protects = false
        val sometimes = object : ClientMessageSecurity {
            override suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean) = true

            override suspend fun protectRequest(
                request: CoapMessage, peer: Endpoint, maxMessageSize: Int,
            ): ProtectedRequest? = if (protects) Marking.protectRequest(request, peer, maxMessageSize) else null
        }
        val security = CombinedRequestSecurity(sometimes, message3)
        assertNull(security.protectRequest(request(), peer))
        protects = true
        assertTrue(assertNotNull(security.protectRequest(request(), peer)).message.options.edhoc)
        assertEquals(0, currentTime, "nobody waited")
    }
}
