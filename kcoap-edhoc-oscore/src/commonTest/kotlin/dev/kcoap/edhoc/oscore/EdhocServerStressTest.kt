package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.ConnectionIdentifier
import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocException
import dev.kcoap.edhoc.EdhocInitiator
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.testkit.Stress
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.test.runTest
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.TimeSource

/**
 * One [EdhocServer] under many clients on real threads, with what the network and an attacker add at the worst
 * moment: every message_3 more than once, and from somebody else. Each handshake ends in one OSCORE context that only
 * its client shares, and the bounds on pending sessions stay exact.
 */
class EdhocServerStressTest {
    private val crypto = DefaultCryptoBackend()
    private val mallory = Endpoint.Udp("198.51.100.66", 5683)
    private val resource = CoapUri.parse("coap://192.0.2.100/.well-known/edhoc")
    private val noSession = EdhocError.unspecified("No EDHOC session for C_R")

    private fun client(number: Int) = Endpoint.Udp("192.0.2.1", 10_000 + number)

    private suspend fun EdhocServer.start(peer: Endpoint, initiator: EdhocInitiator): CoapResponse =
        handle(EdhocOverCoap.message1Request(resource, initiator.createMessage1()).payload, peer, null)

    private suspend fun EdhocServer.continueWith(
        peer: Endpoint, responderId: ConnectionIdentifier, message: ByteArray,
    ): CoapResponse =
        handle(EdhocOverCoap.continuationRequest(resource, responderId, message).payload, peer, null)

    /** One request under [context] and its answer: client and server have the same keys, each the other's. */
    private suspend fun assertServes(server: ServerMessageSecurity, context: SecurityContext, peer: Endpoint) {
        val request = CoapMessage.request(CoapCode.GET) { options { uriPath("lights") } }
        val exchange = assertNotNull(OscoreClient(context).protectRequest(request, peer))
        exchange.assertAnswered(server, peer)
    }

    private suspend fun ProtectedRequest.assertAnswered(server: ServerMessageSecurity, peer: Endpoint) {
        val received = assertNotNull(server.unprotectRequest(message, peer))
        val answer = CoapMessage.response(received.message, CoapCode.CONTENT) { payload("on") }
        val verified = assertIs<ResponseVerification.Verified>(unprotectResponse(received.protectResponse(answer)))
        assertEquals("on", verified.message.payload.decodeToString())
    }

    /** RFC 9528 §8.1 and §9.7: message_3 completes its session once, and only for the peer that began it. */
    @Test
    fun message3CountsOnceWhateverArrivesWithIt() = runTest {
        val peers = Peers.create(crypto)
        val contexts = InMemoryContextRepository()
        val server = EdhocServer(peers.responderConfig(), crypto, contexts)
        val oscore = OscoreServer(contexts)
        Stress.run(iterations = 60, parallelism = 8) {
            val peer = client(iteration)
            val initiator = EdhocInitiator(peers.initiatorConfig(), crypto)
            initiator.processMessage2(server.start(peer, initiator).payload)
            val (message3, session) = initiator.createMessage3()
            val responderId = session.peerConnectionIdentifier

            val answers = Stress.race(
                { server.continueWith(peer, responderId, message3) },
                { server.continueWith(peer, responderId, message3) },
                { server.continueWith(mallory, responderId, message3) },
                { server.continueWith(mallory, responderId, noSession.encode()) },
            ).map { it.getOrThrow() }
            val completed = answers.filter { it.payload.isEmpty() }
            assertEquals(1, completed.size, "answers without an error in handshake $iteration")
            assertTrue(answers.indexOf(completed.single()) < 2, "completed by somebody else")
            for (answer in answers - completed.single()) assertEquals(noSession, EdhocError.decode(answer.payload))

            assertServes(oscore, session.oscoreContext(crypto), peer)
        }
        assertEquals(0, server.pendingSessions())
    }

    /** RFC 9668 §3.3.1: of copies of a combined request that arrive at once, one is processed, with one new context. */
    @Test
    fun aCombinedRequestCountsOnce() = runTest {
        val peers = Peers.create(crypto)
        val contexts = InMemoryContextRepository()
        val server = EdhocServer(peers.responderConfig(), crypto, contexts)
        val security = CombinedRequestServer(server, OscoreServer(contexts))
        Stress.run(iterations = 40, parallelism = 8) {
            val peer = client(iteration)
            val handshake = EdhocClientHandshake(peers.initiatorConfig(), crypto, resource) {
                server.handle(it.payload, peer, it.options.echo)
            }
            val (_, protection) = handshake.runCombined()
            val request = CoapMessage.request(CoapCode.GET) { options { uriPath("lights") } }
            val exchange = assertNotNull(protection.protectRequest(request, peer))

            val copies = Stress.race(*Array(3) { suspend { security.unprotectRequest(exchange.message, peer) } })
            val accepted = copies.mapNotNull { it.getOrNull() }
            assertEquals(1, accepted.size, "copies accepted of combined request $iteration")
            copies.mapNotNull { it.exceptionOrNull() }.forEach { assertIs<MessageSecurityException>(it) }
            val plain = CoapMessage.response(accepted.single().message, CoapCode.CONTENT) { payload("on") }
            val answer = accepted.single().protectResponse(plain)
            assertIs<ResponseVerification.Verified>(exchange.unprotectResponse(answer))

            // From now on requests go without message_3, several at once.
            Stress.race(
                *Array(3) {
                    suspend { assertNotNull(protection.protectRequest(request, peer)).assertAnswered(security, peer) }
                },
            ).forEach { it.getOrThrow() }
        }
        assertEquals(0, server.pendingSessions())
    }

    /**
     * A full server drops its oldest session for a new one while that one's message_3 may be arriving. Whichever wins,
     * a client that hears no error has a context at the server, and one that hears an error has none; no place is lost
     * or counted twice.
     */
    @Test
    fun evictionRacesCompletion() = runTest {
        val peers = Peers.create(crypto)
        val contexts = InMemoryContextRepository()
        val server = EdhocServer(
            peers.responderConfig(), crypto, contexts,
            maxPendingSessions = PLACES, maxPendingSessionsPerPeer = 1, addressVerificationThreshold = NEVER,
            pendingSessionGracePeriod = Duration.ZERO,
        )
        val oscore = OscoreServer(contexts)
        Stress.run(iterations = 120, parallelism = 2 * PLACES) {
            val peer = client(iteration)
            val initiator = EdhocInitiator(peers.initiatorConfig(), crypto)
            val message2 = server.start(peer, initiator)
            assertTrue(server.pendingSessions() <= PLACES)
            // Refused: every place was taken by a session that composes message_2 or completes.
            if (message2.code == CoapCode.INTERNAL_SERVER_ERROR) return@run
            initiator.processMessage2(message2.payload)
            val (message3, session) = initiator.createMessage3()
            if (iteration % 3 == 0) return@run // A client that goes silent, whose session has to be evicted.
            val answer = server.continueWith(peer, session.peerConnectionIdentifier, message3)
            val context = session.oscoreContext(crypto)
            if (answer.payload.isEmpty()) {
                assertServes(oscore, context, peer)
            } else {
                assertEquals(noSession, EdhocError.decode(answer.payload))
                // Another session may have its C_R by now, and a context under it with other keys.
                assertFailsWith<MessageSecurityException> { assertServes(oscore, context, peer) }
            }
        }
        // Every place can be had again: none leaked. A session that waits makes room.
        repeat(2 * PLACES) {
            val initiator = EdhocInitiator(peers.initiatorConfig(), crypto)
            initiator.processMessage2(server.start(client(1_000 + it), initiator).payload)
        }
        assertEquals(PLACES, server.pendingSessions())
    }

    /** RFC 9668 §3.3.1 step 3 with the application's own call: one of the callers gets the context, no other. */
    @Test
    fun completeCombinedGivesTheContextToOneCaller() = runTest {
        val peers = Peers.staticDiffieHellman(crypto)
        val contexts = InMemoryContextRepository()
        val server = EdhocServer(peers.responderConfig(), crypto, contexts)
        Stress.run(iterations = 40, parallelism = 8) {
            val peer = client(iteration)
            val initiator = EdhocInitiator(peers.initiatorConfig(), crypto)
            initiator.processMessage2(server.start(peer, initiator).payload)
            val (message3, session) = initiator.createMessage3()
            val outcomes = Stress.race(
                *Array(4) { suspend { server.completeCombined(session.peerConnectionIdentifier, message3, peer) } },
            )
            assertEquals(1, outcomes.count { it.isSuccess }, "contexts of handshake $iteration")
            outcomes.mapNotNull { it.exceptionOrNull() }.forEach { assertIs<EdhocException>(it) }
        }
    }

    /** RFC 9175 §2.4: the first clients that are asked for their address at once all get a value that verifies. */
    @Test
    fun theFirstChallengesOnSeveralThreadsShareOneKey() = runTest {
        // The platform's generator lets one caller in at a time, which would keep the callers here apart.
        val quick = object : CryptoBackend by crypto {
            override suspend fun randomBytes(size: Int): ByteArray = Random.nextBytes(size)
        }
        Stress.run(iterations = 1_000, parallelism = 1) {
            val check = AddressCheck(quick, TimeSource.Monotonic)
            val echoes = Stress.race(*Array(4) { suspend { check.challenge(client(it)) } }).map { it.getOrThrow() }
            for ((number, echo) in echoes.withIndex()) assertTrue(check.isVerified(client(number), echo), "$number")
        }
    }

    private companion object {
        const val PLACES = 4
    }
}
