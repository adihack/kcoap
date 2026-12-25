package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.EadHandler
import dev.kcoap.edhoc.EadItem
import dev.kcoap.edhoc.EdhocInitiator
import dev.kcoap.edhoc.EdhocMessage
import dev.kcoap.edhoc.oscore.EdhocStack.Companion.edhocStack
import dev.kcoap.testkit.InMemoryConnections
import dev.kcoap.testkit.InMemoryLink
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import dev.kcoap.transport.SessionId
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TestTimeSource
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield

/**
 * A busy EDHOC server asks for a verified address before it computes message_2 (RFC 9528 Appendix A.2, RFC 9175 §2.4),
 * so a flood of message_1 from spoofed addresses costs it an HMAC each and keeps no honest client out.
 */
class AddressCheckTest {
    /** Counts what message_1 and message_2 cost: ephemeral keys and hashes. HMAC is what the check itself takes. */
    private class Counting(private val delegate: CryptoBackend) : CryptoBackend by delegate {
        var keys = 0
        var hashes = 0

        override suspend fun generateKeyPair(type: KeyType): KeyPair = delegate.generateKeyPair(type).also { keys++ }

        override suspend fun digest(algorithm: HashAlgorithm, data: ByteArray): ByteArray =
            delegate.digest(algorithm, data).also { hashes++ }
    }

    /** Pads one message, as EAD items or a certificate chain would. */
    private class Large(private val message: EdhocMessage, private val size: Int) : EadHandler {
        override suspend fun produce(message: EdhocMessage): List<EadItem> =
            if (message == this.message) listOf(EadItem.padding(ByteArray(size))) else emptyList()
    }

    private val crypto = InstantCrypto(DefaultCryptoBackend())
    private val alice = Endpoint.Udp("192.0.2.7", 5683)

    /** `true, message_1` of a new Initiator, which anyone may send again and again. */
    private suspend fun message1(peers: Peers): ByteArray = EdhocOverCoap.message1Request(
        CoapUri.parse("coap://192.0.2.1/.well-known/edhoc"),
        EdhocInitiator(peers.initiatorConfig(), crypto).createMessage1(),
    ).payload

    private suspend fun server(peers: Peers, threshold: Int, time: TestTimeSource = TestTimeSource(), backend: CryptoBackend = crypto) =
        EdhocServer(peers.responderConfig(), backend, CountingContexts(), timeSource = time, addressVerificationThreshold = threshold)

    private fun assertChallenge(response: CoapResponse): ByteArray {
        assertEquals(CoapCode.UNAUTHORIZED, response.code)
        assertEquals(0, response.payloadSize)
        return response.options.echo!!
    }

    @Test
    fun aFloodFromSpoofedAddressesKeepsNoHonestClientOut() = runTest {
        val counting = Counting(crypto)
        val events = mutableListOf<EdhocServerEvent>()
        val stack = edhocStack(crypto, udp = InMemoryNetwork(backgroundScope, Random(1))) { peers, contexts ->
            EdhocServer(
                peers.responderConfig(), counting, contexts, timeSource = testScheduler.timeSource, eventListener = { events += it },
            )
        }
        val message1 = message1(stack.peers)
        val answers = (0 until 1000).map { stack.edhoc.handle(message1, Endpoint.Udp("198.51.100.${it % 250}", 1024 + it), null) }
        assertEquals(32, answers.count { it.code == CoapCode.CHANGED }, "half of the 64 places")
        assertEquals(968, answers.count { it.code == CoapCode.UNAUTHORIZED })
        assertEquals(32, counting.keys)
        assertEquals(32, stack.edhoc.pendingSessions())
        assertTrue(events.isEmpty(), "nobody was refused or evicted: $events")

        stack.handshake().run()

        val message1Requests = stack.requests().filter { it.payload.first() == 0xF5.toByte() }
        assertEquals(listOf(false, true), message1Requests.map { it.options.echo != null }, "one more round trip")
        assertEquals(1, stack.contexts.added)
        stack.close()
    }

    /** Asked at once, every message_1 costs neither a hash nor a key, and the answer is no larger than the request. */
    @Test
    fun aChallengeComesBeforeAnyEdhocProcessing() = runTest {
        val peers = Peers.create(crypto)
        val counting = Counting(crypto)
        val server = server(peers, threshold = 0, backend = counting)
        val message1 = message1(peers)
        val request = CoapMessage.request(CoapCode.POST) {
            token = ByteArray(8)
            options { uriPath(EdhocOverCoap.WELL_KNOWN_PATH) }
            payload = message1
        }
        repeat(100) {
            val response = server.handle(message1, Endpoint.Udp("198.51.100.1", 1024 + it), null)
            assertChallenge(response)
            assertTrue(UdpMessageCodec.encode(response.toMessage(request.token)).size <= UdpMessageCodec.encode(request).size)
        }
        assertEquals(0, counting.keys + counting.hashes)
        assertEquals(0, server.pendingSessions())
    }

    @Test
    fun anEchoValueVerifiesOnlyItsAddressAndForAWhile() = runTest {
        val peers = Peers.create(crypto)
        val time = TestTimeSource()
        val server = server(peers, threshold = 0, time)
        val message1 = message1(peers)
        val echo = assertChallenge(server.handle(message1, alice, null))

        for ((case, value) in mapOf(
            "empty" to ByteArray(0),
            "of another length" to echo.copyOf(echo.size - 1),
            "with another time" to echo.copyOf().also { it[7] = (it[7] + 1).toByte() },
            "with another MAC" to echo.copyOf().also { it[it.size - 1] = (it.last() + 1).toByte() },
            "of another server" to assertChallenge(server(peers, threshold = 0).handle(message1, alice, null)),
        )) {
            assertEquals(CoapCode.UNAUTHORIZED, server.handle(message1, alice, value).code, case)
        }
        assertEquals(CoapCode.UNAUTHORIZED, server.handle(message1, Endpoint.Udp(alice.host, alice.port + 1), echo).code, "another port")
        assertEquals(CoapCode.UNAUTHORIZED, server.handle(message1, Endpoint.Opaque("udp", alice.host), echo).code, "another link")

        assertEquals(CoapCode.CHANGED, server.handle(message1, alice, echo).code)
        time += 93.seconds
        assertEquals(CoapCode.CHANGED, server.handle(message1, alice, echo).code, "93 s old")
        time += 1.seconds
        assertEquals(CoapCode.UNAUTHORIZED, server.handle(message1, alice, echo).code, "94 s old")
    }

    /** A server asks no peer on a connection, but a value is bound to one all the same, and to the kind of its link. */
    @Test
    fun aValueForOnePeerIsNoneForAnyOther() = runTest {
        val check = AddressCheck(crypto, TestTimeSource())
        val peers = listOf(
            alice,
            Endpoint.Opaque("udp", "5683 ${alice.host}"),
            Endpoint.Opaque("udp5683", " ${alice.host}"),
            Endpoint.Tcp(alice.host, alice.port),
            Endpoint.WebSocket("ws://192.0.2.7/.well-known/coap"),
            Endpoint.Secure(SessionId(1), 1, alice, PeerIdentity.None),
        )
        for (peer in peers) {
            val echo = check.challenge(peer)
            assertEquals(listOf(peer), peers.filter { check.isVerified(it, echo) })
        }
    }

    /** Two clients that are the first to be asked, at the same time, get values under the same key. */
    @Test
    fun theFirstChallengesShareOneKey() = runTest {
        val peers = Peers.create(crypto)
        val slow = object : CryptoBackend by crypto {
            override suspend fun randomBytes(size: Int): ByteArray = crypto.randomBytes(size).also { yield() }
        }
        val server = server(peers, threshold = 0, backend = slow)
        val message1 = message1(peers)
        val bob = Endpoint.Udp("192.0.2.8", 5683)
        val echoes = listOf(alice, bob).map { it to async { assertChallenge(server.handle(message1, it, null)) } }
        for ((peer, echo) in echoes) assertEquals(CoapCode.CHANGED, server.handle(message1, peer, echo.await()).code, "$peer")
    }

    /** Only an address that can be spoofed needs the check; and a resource that passes no Echo gets no challenge. */
    @Test
    fun connectionsDtlsAndTheFormWithoutEchoAreNotAsked() = runTest {
        val peers = Peers.create(crypto)
        val server = server(peers, threshold = 0)
        val message1 = message1(peers)
        for (peer in listOf(
            Endpoint.Tcp("192.0.2.7", 5683),
            Endpoint.WebSocket("ws://192.0.2.7/.well-known/coap"),
            Endpoint.Secure(SessionId(1), 1, alice, PeerIdentity.None),
        )) {
            assertEquals(CoapCode.CHANGED, server.handle(message1, peer, null).code, "$peer")
        }
        assertEquals(CoapCode.CHANGED, server.handle(message1, alice).code)

        val radio = Endpoint.Opaque("ble", "00:11")
        val echo = assertChallenge(server.handle(message1, radio, null))
        assertEquals(CoapCode.CHANGED, server.handle(message1, radio, echo).code)
        assertFailsWith<IllegalArgumentException> { server(peers, threshold = -1) }
    }

    /**
     * The threshold counts the sessions in progress. One of all places asks once they are taken, before the oldest
     * session has to make room; only a higher one never asks.
     */
    @Test
    fun aThresholdOfAllPlacesAsksWhenTheyAreTakenAndAHigherOneNeverAsks() = runTest {
        val peers = Peers.create(crypto)
        val message1 = message1(peers)
        for ((threshold, whenFull) in listOf(2 to CoapCode.UNAUTHORIZED, 3 to CoapCode.CHANGED)) {
            val time = TestTimeSource()
            val events = mutableListOf<EdhocServerEvent>()
            val server = EdhocServer(
                peers.responderConfig(), crypto, CountingContexts(), maxPendingSessions = 2, timeSource = time,
                eventListener = { events += it }, addressVerificationThreshold = threshold,
            )
            repeat(2) { assertEquals(CoapCode.CHANGED, server.handle(message1, alice, null).code) }
            time += 11.seconds
            assertEquals(whenFull, server.handle(message1, alice, null).code, "threshold $threshold")
            assertEquals(if (threshold == 2) 0 else 1, events.count { it is EdhocServerEvent.SessionEvicted })
        }
        // The default of a server with one place: half of it, rounded up.
        val single = EdhocServer(peers.responderConfig(), crypto, CountingContexts(), maxPendingSessions = 1)
        assertEquals(CoapCode.CHANGED, single.handle(message1, alice, null).code)
        assertChallenge(single.handle(message1, alice, null))
    }

    /** Through the stack: over a connection the handshake takes its two requests, however busy the server is. */
    @Test
    fun aHandshakeOverAConnectionTakesNoExtraRoundTrip() = runTest {
        val stack = edhocStack(crypto, InMemoryLink.Connections(InMemoryConnections())) { peers, contexts ->
            EdhocServer(peers.responderConfig(), crypto, contexts, addressVerificationThreshold = 0)
        }
        stack.handshake().run()
        assertEquals(2, stack.requests().size)
        stack.close()
    }

    /** A message_1 larger than a datagram, for its EAD_1, is asked once the server has all of it, and all of it goes again. */
    @Test
    fun aMessage1InBlocksGetsPastTheCheck() = runTest {
        val network = InMemoryNetwork(backgroundScope, Random(1))
        val stack = edhocStack(crypto, udp = network) { peers, contexts ->
            EdhocServer(peers.responderConfig(), crypto, contexts, addressVerificationThreshold = 0)
        }
        val config = stack.peers.initiatorConfig(eadHandler = Large(EdhocMessage.MESSAGE_1, 2_500))
        stack.handshake(config).run()
        assertEquals(1, stack.contexts.added)
        assertEquals(1, stack.received.count { it.options.echo != null })
        // A block of 1024 bytes no longer fits next to the value, so the second time they have 512.
        val blocks = stack.requests().mapNotNull { it.options.block1 }.map { it.number.toInt() to it.size }
        val again = List(5) { it to 512 }
        assertEquals(listOf(0 to 1024, 1 to 1024, 2 to 1024, 2 to 1024) + again, blocks)
        stack.close()
    }

    /**
     * Two checks on one path: the EDHOC server's, and the CoAP server's under ALL_RESPONSES, which holds a message_2
     * much larger than message_1 back until the client answered an Echo of its own.
     */
    @Test
    fun theHandshakeAnswersTheCheckOfTheCoapServerAsWell() = runTest {
        val stack = edhocStack(crypto, udp = InMemoryNetwork(backgroundScope, Random(1)), amplification = AmplificationPolicy.ALL_RESPONSES) { peers, contexts ->
            EdhocServer(
                peers.responderConfig(eadHandler = Large(EdhocMessage.MESSAGE_2, 600)), crypto, contexts, addressVerificationThreshold = 0,
            )
        }
        stack.handshake().run()
        assertEquals(1, stack.contexts.added)
        assertEquals(2, stack.received.count { it.options.echo != null }, "each server layer asked once")
        stack.close()
    }

    /** A carrier other than the CoAP client answers the 4.01 too, once. */
    @Test
    fun theHandshakeAnswersAChallengeOnAnyCarrier() = runTest {
        val peers = Peers.create(crypto)
        val server = server(peers, threshold = 0)
        val origin = CoapUri.parse("coap://192.0.2.1")
        EdhocClientHandshake(peers.initiatorConfig(), crypto, origin) { server.handle(it.payload, alice, it.options.echo) }.run()

        var requests = 0
        val stubborn = EdhocClientHandshake(peers.initiatorConfig(), crypto, origin) {
            requests++
            CoapResponse.error(CoapCode.UNAUTHORIZED).withOptions { echo(byteArrayOf(1)) }
        }
        val failure = assertFailsWith<EdhocTransferException> { stubborn.run() }
        assertEquals(CoapCode.UNAUTHORIZED, failure.response!!.code)
        assertEquals(2, requests)
    }
}
