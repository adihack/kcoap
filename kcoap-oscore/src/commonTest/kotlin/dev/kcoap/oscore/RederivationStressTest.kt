package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.Stress
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlinx.coroutines.test.runTest

/**
 * RFC 8613 Appendix B.2 under real threads: requests that meet a server without their context at the same time, each of
 * them several times, are processed once each, and both sides end in one context.
 */
class RederivationStressTest {
    private val recorder = NonceRecorder(DefaultCryptoBackend())
    private val secret = ByteArray(16) { (it * 5).toByte() }
    private val peer = Endpoint.Udp("192.0.2.1", 5683)
    private val clientParameters = SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2))
    private val serverParameters = SecurityContextParameters(secret, byteArrayOf(2), byteArrayOf(1))

    private suspend fun OscoreClient.protect(): ProtectedRequest =
        assertNotNull(protectRequest(CoapMessage.request(CoapCode.POST) { options { uriPath("lights") } }, peer))

    private suspend fun OscoreServer.unprotect(request: ProtectedRequest): UnprotectedRequest =
        assertNotNull(unprotectRequest(request.message, peer))

    @Test
    fun rfc8613AppendixB2RequestsAtTheSameTimeAreProcessedOnceAndEndInOneContext() = runTest {
        repeat(ROUNDS) {
            val client = OscoreClient(ClientRederivation(clientParameters, recorder))
            val server = OscoreServer(ServerRederivation(listOf(serverParameters), recorder))

            val requests = Stress.race(
                *Array(REQUESTS) {
                    // One that another request was faster than may have its context at once, and needs no response #1.
                    suspend {
                        val request1 = client.protect()
                        val received = server.unprotect(request1)
                        val challenge = received.challenge
                        if (challenge != null) request1.verified(received.protectResponse(challenge))
                        client.protect()
                    }
                },
            ).map { it.getOrThrow() }
            assertEquals(1, requests.map { it.cacheScope }.toSet().size, "one context on the client")

            val copies = Array(COPIES * REQUESTS) { copy -> suspend { server.unprotect(requests[copy % REQUESTS]) } }
            val arrivals = Stress.race(*copies)
            for (index in 0 until REQUESTS) {
                val ofRequest = arrivals.filterIndexed { copy, _ -> copy % REQUESTS == index }
                val accepted = ofRequest.mapNotNull { it.getOrNull() }
                assertNull(accepted.single().challenge, "request $index was processed once")
            }
        }
        recorder.assertNoNonceUsedTwice()
    }

    private companion object {
        const val ROUNDS = 25
        const val REQUESTS = 4
        const val COPIES = 3
    }
}
