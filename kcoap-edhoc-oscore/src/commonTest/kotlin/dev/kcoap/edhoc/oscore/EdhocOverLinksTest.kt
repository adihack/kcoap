package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.CredentialResolver
import dev.kcoap.edhoc.EadHandler
import dev.kcoap.edhoc.EadItem
import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocException
import dev.kcoap.edhoc.EdhocMessage
import dev.kcoap.edhoc.EdhocPeerErrorException
import dev.kcoap.edhoc.oscore.EdhocStack.Companion.edhocStack
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.MutableSecurityContextRepository
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.testkit.InMemoryConnections
import dev.kcoap.testkit.InMemoryLink
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.LinkConditions
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * The sequential flow of EDHOC over CoAP (RFC 9528 Appendix A.2.1) through kcoap's client and server behaves the same
 * on every link: each test runs once over datagrams ([EdhocOverDatagramsTest]) and once on connections
 * ([EdhocOverConnectionsTest]), in virtual time, on every target. [CombinedFlowTest] has the flow of RFC 9668.
 */
abstract class EdhocOverLinksTest {
    internal val crypto = InstantCrypto(DefaultCryptoBackend())

    /** Whether a message of 3000 bytes goes in blocks (RFC 7959) on [link]. */
    protected abstract val splitsLargeMessages: Boolean

    /** The link under test, on [network] or on [connections]. */
    protected abstract fun link(network: InMemoryNetwork, connections: InMemoryConnections): InMemoryLink

    private fun TestScope.link() = link(InMemoryNetwork(backgroundScope, Random(1)), InMemoryConnections(chunkSize = 7))

    /** Pads every message it sends, as certificate chains and post-quantum keys would. */
    private class Padding(private val size: Int) : EadHandler {
        override suspend fun produce(message: EdhocMessage): List<EadItem> = listOf(EadItem.padding(ByteArray(size)))
    }

    /** The answers to the client's POSTs to the EDHOC resource. */
    private fun EdhocStack.edhocAnswers(): List<CoapMessage> =
        received.filter { it.isResponse && it.options.contentFormat == ContentFormat.EDHOC_CBOR_SEQ }

    /** One request under the context the handshake gave, which shows that both sides have the same keys. */
    internal suspend fun EdhocStack.usesContextOf(session: EdhocOscoreSession) {
        security.install(client, base, OscoreClient(session.oscore))
        assertEquals("on", client.get(uri("/lights")).payloadAsText())
        assertEquals(1, contexts.added)
    }

    @Test
    fun rfc9528AppendixA_2_1TheSequentialFlowWithAndWithoutMessage4() = runTest {
        for (withMessage4 in listOf(false, true)) {
            val stack = edhocStack(crypto, link(), edhoc = { peers, contexts ->
                EdhocServer(peers.responderConfig(), crypto, contexts, sendMessage4 = withMessage4)
            })

            val session = stack.handshake().run(expectMessage4 = withMessage4)

            stack.usesContextOf(session)
            // Table 9: a request names its connection identifier, message_1 with true, a response has only the message.
            val requests = stack.requests().filter { it.options.path == "/.well-known/edhoc" }
            assertEquals(List(2) { ContentFormat.CID_EDHOC_CBOR_SEQ }, requests.map { it.options.contentFormat })
            assertEquals(if (withMessage4) 2 else 1, stack.edhocAnswers().size, "message_2, and message_4 when it is sent")
            assertTrue(stack.received.filter { it.isResponse }.take(2).all { it.code == CoapCode.CHANGED })
            assertEquals(0, stack.edhoc.pendingSessions())
            stack.close()
        }
    }

    /** RFC 9528 §10.10: the resource has the type core.edhoc, so a client finds it wherever the server has it. */
    @Test
    fun rfc9528Section10_10TheResourceIsFoundByDiscoveryAndUsed() = runTest {
        val stack = edhocStack(
            crypto, link(), edhocName = "kex", unprotectedPaths = setOf("/.well-known/core", "/.well-known/kex"),
        )

        val found = stack.client.discover(stack.base).single { EdhocOverCoap.RESOURCE_TYPE in it.resourceTypes }.target

        assertEquals("/.well-known/kex", found)
        stack.usesContextOf(stack.handshake(path = found).run())
        assertTrue(stack.sent.none { it.options.path == "/.well-known/edhoc" })
        stack.close()
    }

    /**
     * The application revokes a client that authenticated with EDHOC: it removes the context it got at the end of the
     * handshake (RFC 9528 Appendix A.1). The client's observation ends with it, without a further message.
     */
    @Test
    fun anObservationEndsWithTheContextOfItsHandshake() = runTest {
        val established = mutableListOf<SecurityContext>()
        val stack = edhocStack(crypto, link(), edhoc = { peers, contexts ->
            val listener = EdhocSessionListener { _, context -> established += context }
            EdhocServer(peers.responderConfig(), crypto, contexts, listener = listener)
        })
        var state = 0
        val counter = object : ObservableResource("counter") {
            override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content("$state")
        }
        stack.server.add(counter)
        stack.usesContextOf(stack.handshake().run())
        val values = mutableListOf<String>()
        backgroundScope.launch { stack.client.observe(stack.uri("/counter")).collect { values += it.payloadAsText() } }
        delay(1.seconds)
        state = 1
        counter.notifyObservers()
        delay(1.seconds)
        assertEquals(listOf("0", "1"), values)
        val received = stack.received.size

        assertTrue(stack.contexts.remove(established.single()))
        state = 2
        counter.notifyObservers()
        delay(1.minutes)

        assertEquals(listOf("0", "1"), values)
        assertEquals(received, stack.received.size, "nothing on the wire")
        assertEquals(0, counter.observerCount)
        stack.close()
    }

    /**
     * RFC 9528 §9.7: what clients can make the server keep is bounded. A repository without room, here since its only
     * context has an observation, takes no context of a new handshake, which fails with an EDHOC error at its last
     * step.
     */
    @Test
    fun rfc9528Section9_7AFullRepositoryRefusesTheHandshake() = runTest {
        val full = InMemoryContextRepository(maxEstablishedContexts = 1)
        val stack = edhocStack(crypto, link(), edhoc = { peers, contexts ->
            // Finds contexts where the OSCORE server does, and puts them where there is room for one.
            val bounded = object : MutableSecurityContextRepository by contexts {
                override suspend fun addIfAbsent(context: SecurityContext): Boolean =
                    full.addIfAbsent(context) && contexts.addIfAbsent(context)
            }
            EdhocServer(peers.responderConfig(), crypto, bounded)
        })
        val counter = object : ObservableResource("counter") {
            override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content("state")
        }
        stack.server.add(counter)
        stack.usesContextOf(stack.handshake().run())
        val observing = backgroundScope.launch { stack.client.observe(stack.uri("/counter")).collect {} }
        delay(1.seconds)
        assertEquals(1, counter.observerCount)

        val failure = assertFailsWith<EdhocPeerErrorException> { stack.handshake().run() }

        assertEquals("Connection identifier in use", failure.error.diagnostic)
        assertEquals(CoapCode.BAD_REQUEST, stack.edhocAnswers().last().code)
        assertEquals(1, stack.contexts.added)
        assertEquals(0, stack.edhoc.pendingSessions())
        assertEquals(1, counter.observerCount, "the observation goes on")

        observing.cancel()
        delay(1.seconds)
        stack.handshake().run()
        assertEquals(2, stack.contexts.added, "room again")
        stack.close()
    }

    /** RFC 9528 Appendix A.2: Block-wise carries messages that do not fit a datagram, in both directions. */
    @Test
    fun rfc9528AppendixA_2LargeMessagesArriveWhole() = runTest {
        val stack = edhocStack(crypto, link(), edhoc = { peers, contexts ->
            EdhocServer(peers.responderConfig(eadHandler = Padding(3000)), crypto, contexts, sendMessage4 = true)
        })

        val session = stack.handshake(stack.peers.initiatorConfig(eadHandler = Padding(3000))).run(expectMessage4 = true)

        stack.usesContextOf(session)
        assertEquals(splitsLargeMessages, stack.sent.any { it.options.block1 != null }, "message_1 and message_3")
        assertEquals(splitsLargeMessages, stack.received.any { it.options.block2 != null }, "message_2 and message_4")
        stack.close()
    }

    /** RFC 9528 Appendix A.2.3: the server's EDHOC error comes in a 4.00, and the client raises what it says. */
    @Test
    fun rfc9528AppendixA_2_3ARejectedMessage3IsAnErrorMessageInA400() = runTest {
        val stack = edhocStack(crypto, link(), edhoc = { peers, contexts ->
            EdhocServer(peers.responderConfig(credentialResolver = CredentialResolver { emptyList() }), crypto, contexts)
        })

        val failure = assertFailsWith<EdhocPeerErrorException> { stack.handshake().run() }

        assertEquals(EdhocError.UNKNOWN_CREDENTIAL_REFERENCED, failure.error.code)
        val answer = stack.edhocAnswers().last()
        assertEquals(CoapCode.BAD_REQUEST, answer.code)
        assertContentEquals(failure.error.encode(), answer.payload)
        assertEquals(0, stack.contexts.added)
        assertEquals(0, stack.edhoc.pendingSessions())
        stack.close()
    }

    /** RFC 9528 Appendix A.2.3: a failure of the server is an EDHOC error message in a 5.00. */
    @Test
    fun rfc9528AppendixA_2_3AFailingServerIsAnErrorMessageInA500() = runTest {
        val stack = edhocStack(crypto, link(), edhoc = { peers, contexts ->
            val full = object : MutableSecurityContextRepository by contexts {
                override suspend fun addIfAbsent(context: SecurityContext): Boolean = throw IllegalStateException("The repository is full")
            }
            EdhocServer(peers.responderConfig(), crypto, full)
        })

        val failure = assertFailsWith<EdhocPeerErrorException> { stack.handshake().run() }

        assertEquals("EDHOC failed", failure.error.diagnostic)
        assertEquals(CoapCode.INTERNAL_SERVER_ERROR, stack.edhocAnswers().last().code)
        stack.close()
    }

    /**
     * RFC 9528 §7: a message is processed once. message_3 that comes again as a request of its own, which CoAP's
     * deduplication does not catch, finds no session, and neither adds a context nor ends the one there is.
     */
    @Test
    fun rfc9528Section7AMessage3SentAgainAsANewRequestChangesNothing() = runTest {
        val stack = edhocStack(crypto, link())
        val session = stack.handshake().run()
        val message3 = stack.continuations().single()

        val answer = stack.client.post(stack.uri("/.well-known/edhoc"), message3.payload, ContentFormat.CID_EDHOC_CBOR_SEQ)

        assertEquals(CoapCode.BAD_REQUEST, answer.code)
        assertEquals("No EDHOC session for C_R", EdhocError.decode(answer.payload).diagnostic)
        stack.usesContextOf(session)
        stack.close()
    }

    /** RFC 9528 §6: a client that refuses message_2 says so in a POST, which frees the server's session. */
    @Test
    fun rfc9528Section6ARefusedMessage2FreesTheServersSession() = runTest {
        val stack = edhocStack(crypto, link())
        val trustsNobody = stack.peers.initiatorConfig(credentialResolver = CredentialResolver { emptyList() })

        val failure = assertFailsWith<EdhocException> { stack.handshake(trustsNobody).run() }

        assertEquals(EdhocError.UNKNOWN_CREDENTIAL_REFERENCED, failure.errorCode)
        assertEquals(1, stack.continuations().size, "the error message")
        assertEquals(0, stack.edhoc.pendingSessions())
        assertEquals(0, stack.contexts.added)
        stack.close()
    }
}

/** [EdhocOverLinksTest] over datagrams (RFC 7252), and what only they do: lose, repeat and delay messages. */
class EdhocOverDatagramsTest : EdhocOverLinksTest() {
    override val splitsLargeMessages: Boolean get() = true

    override fun link(network: InMemoryNetwork, connections: InMemoryConnections): InMemoryLink = InMemoryLink.Datagrams(network)

    /**
     * RFC 9528 Appendix A.2: CoAP makes the flow reliable. A message_3 that is repeated because its answer got lost
     * is answered again and not processed twice.
     */
    @Test
    fun rfc9528AppendixA_2TheSequentialFlowCompletesOverALossyNetwork() = runTest {
        for (seed in 1..10) {
            val network = InMemoryNetwork(backgroundScope, Random(seed))
            network.conditions = LinkConditions(lossRate = 0.15, duplicationRate = 0.15, latency = 20.milliseconds, jitter = 10.milliseconds)
            val withMessage4 = seed % 2 == 0
            val stack = edhocStack(crypto, InMemoryLink.Datagrams(network), edhoc = { peers, contexts ->
                EdhocServer(peers.responderConfig(), crypto, contexts, sendMessage4 = withMessage4, timeSource = testScheduler.timeSource)
            })

            stack.usesContextOf(stack.handshake().run(expectMessage4 = withMessage4))

            assertEquals(0, stack.edhoc.pendingSessions(), "seed $seed")
            stack.close()
        }
    }
}

/** [EdhocOverLinksTest] on connections (RFC 8323), CoAP over TCP framing in pieces of 7 bytes. */
class EdhocOverConnectionsTest : EdhocOverLinksTest() {
    override val splitsLargeMessages: Boolean get() = false

    override fun link(network: InMemoryNetwork, connections: InMemoryConnections): InMemoryLink = InMemoryLink.Connections(connections)
}
