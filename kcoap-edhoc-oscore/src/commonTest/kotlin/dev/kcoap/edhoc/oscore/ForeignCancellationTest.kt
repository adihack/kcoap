package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.CredentialResolver
import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocException
import dev.kcoap.edhoc.EdhocInitiator
import dev.kcoap.edhoc.EdhocPeerErrorException
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.MutableSecurityContextRepository
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.time.Duration.Companion.milliseconds

/**
 * Something the application gives to EDHOC, such as a credential resolver that asks a directory, bounds its own time
 * with `withTimeout`. When that expires a `CancellationException` comes out while the handshake's caller is still
 * active: a failure of that side, which must be answered and seen, and not the end of a coroutine nobody hears of.
 */
class ForeignCancellationTest {
    private val crypto = InstantCrypto(DefaultCryptoBackend())
    private val peer = Endpoint.Udp("192.0.2.7", 5683)
    private val server = CoapUri.parse("coap://192.0.2.1/edhoc")
    private val timingOut = CredentialResolver { expire() }

    private suspend fun expire(): Nothing = withTimeout(1.milliseconds) { awaitCancellation() }

    private fun client(edhoc: EdhocServer, peers: Peers, resolver: CredentialResolver? = null, seen: MutableList<CoapResponse> = mutableListOf()) =
        EdhocClientHandshake(
            if (resolver == null) peers.initiatorConfig() else peers.initiatorConfig(credentialResolver = resolver),
            crypto, server,
        ) { edhoc.handle(it.payload, peer, null).also(seen::add) }

    private fun assertServerError(response: CoapResponse) {
        assertEquals(CoapCode.INTERNAL_SERVER_ERROR, response.code)
        assertEquals(EdhocError.unspecified("EDHOC failed"), EdhocError.decode(response.payload))
    }

    @Test
    fun aResolverTimingOutOnTheServerIsAnsweredAsAServerError() = runTest {
        val peers = Peers.create(crypto)
        val edhoc = EdhocServer(peers.responderConfig(credentialResolver = timingOut), crypto, InMemoryContextRepository())
        val responses = mutableListOf<CoapResponse>()

        assertFailsWith<EdhocPeerErrorException> { client(edhoc, peers, seen = responses).run() }
        assertServerError(responses.last())

        val initiator = EdhocInitiator(peers.initiatorConfig(), crypto)
        val message2 = edhoc.handle(EdhocOverCoap.message1Request(server, initiator.createMessage1()).payload, peer, null).payload
        initiator.processMessage2(message2)
        val (message3, session) = initiator.createMessage3()
        val failure = assertFailsWith<EdhocException>("RFC 9668") {
            edhoc.completeCombined(session.peerConnectionIdentifier, message3, peer)
        }
        assertIs<TimeoutCancellationException>(failure.cause)
        assertEquals(0, edhoc.pendingSessions())
    }

    @Test
    fun aRepositoryTimingOutIsAnsweredAsAServerError() = runTest {
        val peers = Peers.create(crypto)
        val slowToFind = object : MutableSecurityContextRepository by InMemoryContextRepository() {
            override suspend fun find(recipientId: ByteArray, idContext: ByteArray?): SecurityContext? = expire()
        }
        val slowToAdd = object : MutableSecurityContextRepository by InMemoryContextRepository() {
            override suspend fun addIfAbsent(context: SecurityContext): Boolean = expire()
        }
        for ((contexts, answers) in listOf(slowToFind to 1, slowToAdd to 2)) {
            val edhoc = EdhocServer(peers.responderConfig(), crypto, contexts)
            val responses = mutableListOf<CoapResponse>()

            assertFailsWith<EdhocPeerErrorException> { client(edhoc, peers, seen = responses).run() }

            assertEquals(answers, responses.size, "message_1 alone, or with message_3")
            assertServerError(responses.last())
            assertEquals(0, edhoc.pendingSessions())
        }
    }

    @Test
    fun aResolverTimingOutOnTheClientFailsTheHandshakeAndTheServerHearsOfIt() = runTest {
        val peers = Peers.create(crypto)
        val edhoc = EdhocServer(peers.responderConfig(), crypto, InMemoryContextRepository())

        val failure = assertFailsWith<EdhocException> { client(edhoc, peers, timingOut).run() }

        assertIs<TimeoutCancellationException>(failure.cause)
        assertEquals("EDHOC failed", EdhocError.decode(failure.errorMessage!!).diagnostic)
        assertEquals(0, edhoc.pendingSessions(), "the server freed the session")
    }

    /** The other half: the caller's own cancellation passes, on both sides. */
    @Test
    fun aCallerCancelledWhileAResolverWaitsIsCancelled() = runTest {
        val peers = Peers.create(crypto)
        for (onServer in listOf(false, true)) {
            val waiting = CompletableDeferred<Unit>()
            val hanging = CredentialResolver {
                waiting.complete(Unit)
                awaitCancellation()
            }
            val config = if (onServer) peers.responderConfig(credentialResolver = hanging) else peers.responderConfig()
            val edhoc = EdhocServer(config, crypto, InMemoryContextRepository())
            var failure: Throwable? = null
            val run = launch {
                try {
                    client(edhoc, peers, if (onServer) null else hanging).run()
                } catch (e: Throwable) {
                    failure = e
                }
            }
            waiting.await()
            run.cancelAndJoin()
            assertIs<CancellationException>(failure, "onServer = $onServer")
        }
    }
}
