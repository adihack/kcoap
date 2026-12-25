package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.CipherSuite
import dev.kcoap.edhoc.ConnectionIdentifier
import dev.kcoap.edhoc.ConnectionIdentifierProvider
import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocException
import dev.kcoap.edhoc.oscore.EdhocStack.Companion.edhocStack
import dev.kcoap.oscore.EphemeralSequenceNumberStore
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.MutableSecurityContextRepository
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.oscore.SecurityContextParameters
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

/**
 * RFC 9668 §4.1.1: "The Initiator MUST choose a C_I that is neither used in any current EDHOC session as this peer's EDHOC
 * connection identifier nor the Recipient ID in a current OSCORE Security Context where the ID Context is not present."
 * RFC 9528 §3.3.3: "the Initiator and Responder MUST NOT select connection identifiers such that it results in the same
 * OSCORE Recipient ID."
 */
class ClientContextsTest {
    private val crypto = InstantCrypto(DefaultCryptoBackend())
    private val peer = Endpoint.Udp("192.0.2.7", 5683)
    private val server = CoapUri.parse("coap://192.0.2.1")

    /** Offers [ids] in this order, the last one again and again; [asked] counts. */
    private class Offering(private vararg val ids: Int) : ConnectionIdentifierProvider {
        var asked = 0
            private set

        override suspend fun choose(
            crypto: CryptoBackend,
            peer: ConnectionIdentifier?,
        ): ConnectionIdentifier = ConnectionIdentifier.ofInt(ids[minOf(asked++, ids.size - 1)])
    }

    /** A client with [contexts] and an EDHOC server without CoAP between them; [beforeAnswer] sees each request. */
    private inner class Setup(val peers: Peers, val contexts: ClientContexts = ClientContexts()) {
        var edhoc = EdhocServer(peers.responderConfig(), crypto, InMemoryContextRepository())
        val requests = mutableListOf<CoapRequest>()
        var beforeAnswer: suspend (Int) -> Unit = {}

        fun handshake(
            identifiers: ConnectionIdentifierProvider = ConnectionIdentifierProvider.Random,
            suites: List<CipherSuite> = listOf(CipherSuite.SUITE_0),
        ) = EdhocClientHandshake(
            peers.initiatorConfig(suites, connectionIdentifiers = identifiers), crypto, server, contexts = contexts,
            exchange = ::exchange,
        )

        private suspend fun exchange(request: CoapRequest): CoapResponse {
            requests += request
            beforeAnswer(requests.size)
            return edhoc.handle(request.payload, peer, null)
        }

        suspend fun find(id: Int): SecurityContext? =
            contexts.repository.find(ConnectionIdentifier.ofInt(id).bytes, null)
    }

    private suspend fun setup() = Setup(Peers.create(crypto))

    private val EdhocOscoreSession.ownId: ConnectionIdentifier get() = edhoc.ownConnectionIdentifier

    private suspend fun context(recipientId: ByteArray, idContext: ByteArray? = null): SecurityContext {
        val parameters = SecurityContextParameters(ByteArray(16), byteArrayOf(0x77), recipientId, idContext = idContext)
        return SecurityContext.derive(parameters, crypto, EphemeralSequenceNumberStore())
    }

    @Test
    fun rfc9668Section4_1_1TheRecipientIdOfAnotherContextIsNotChosen() = runTest {
        val setup = setup()
        val first = setup.handshake(Offering(5)).run()
        assertSame(first.oscore, setup.find(5))

        val offering = Offering(5, 5, 6)
        val second = setup.handshake(offering).run()

        assertEquals(ConnectionIdentifier.ofInt(6), second.ownId)
        assertEquals(3, offering.asked)
        assertSame(second.oscore, setup.find(6))
        assertSame(first.oscore, setup.find(5), "the first one stays")
    }

    /** §4.1.1: "The chosen C_I SHOULD NOT be the Recipient ID of any current OSCORE Security Context." */
    @Test
    fun rfc9668Section4_1_1NorThatOfAContextWithAnIdContext() = runTest {
        val setup = setup()
        val five = ConnectionIdentifier.ofInt(5).bytes
        setup.contexts.repository.add(context(five, idContext = byteArrayOf(1)))

        assertEquals(ConnectionIdentifier.ofInt(6), setup.handshake(Offering(5, 6)).run().ownId)
    }

    /** §4.1.1: "neither used in any current EDHOC session as this peer's EDHOC connection identifier". */
    @Test
    fun rfc9668Section4_1_1NorThatOfASessionInProgress() = runTest {
        val setup = setup()
        val isWaiting = CompletableDeferred<Unit>()
        val goOn = CompletableDeferred<Unit>()
        setup.beforeAnswer = { count ->
            if (count == 1) {
                isWaiting.complete(Unit)
                goOn.await()
            }
        }
        val slow = async { setup.handshake(Offering(5)).runCombined() }
        isWaiting.await()

        val quick = setup.handshake(Offering(5, 6)).run()
        goOn.complete(Unit)

        assertEquals(ConnectionIdentifier.ofInt(6), quick.ownId)
        assertEquals(ConnectionIdentifier.ofInt(5), slow.await().session.ownId)
        assertSame(slow.await().session.oscore, setup.find(5), "in the repository before message_3 is out")
    }

    /** RFC 9528 §6.3: message_1 goes out again as a new session, which may use the C_I of the one that ended. */
    @Test
    fun aHandshakeThatNegotiatesTheSuiteKeepsOneIdentifierAtATime() = runTest {
        val setup = setup()
        val config = setup.peers.responderConfig(listOf(CipherSuite.SUITE_1))
        setup.edhoc = EdhocServer(config, crypto, InMemoryContextRepository())

        val session = setup.handshake(Offering(5), listOf(CipherSuite.SUITE_0, CipherSuite.SUITE_1)).run()

        assertEquals(CipherSuite.SUITE_1, session.edhoc.cipherSuite)
        assertEquals(ConnectionIdentifier.ofInt(5), session.ownId)
    }

    @Test
    fun aHandshakeThatFailsOrIsCancelledGivesItsIdentifierBack() = runTest {
        val setup = setup()
        setup.beforeAnswer = { error("no route") }
        assertFailsWith<IllegalStateException> { setup.handshake(Offering(5)).run() }

        val isWaiting = CompletableDeferred<Unit>()
        setup.beforeAnswer = {
            isWaiting.complete(Unit)
            awaitCancellation()
        }
        val cancelled = launch { setup.handshake(Offering(5)).runCombined() }
        isWaiting.await()
        cancelled.cancelAndJoin()
        setup.beforeAnswer = {}

        assertEquals(ConnectionIdentifier.ofInt(5), setup.handshake(Offering(5)).run().ownId)
    }

    /** RFC 9528 §3.3.1 allows an identifier of any length: a client with many servers gets longer ones. */
    @Test
    fun whenTheOneByteIdentifiersAreUsedUpRandomOnesGetLonger() = runTest {
        val setup = setup()
        for (id in -24..23) setup.contexts.repository.add(context(ConnectionIdentifier.ofInt(id).bytes))

        val session = setup.handshake().run()

        assertEquals(2, session.ownId.size)
        assertSame(session.oscore, setup.contexts.repository.find(session.ownId.bytes, null))
    }

    @Test
    fun aProviderWithNothingFreeFailsTheHandshakeBeforeItSendsAnything() = runTest {
        val setup = setup()
        setup.handshake(Offering(5)).run()
        setup.requests.clear()

        val offering = Offering(5)
        val failure = assertFailsWith<EdhocException> { setup.handshake(offering).run() }

        assertTrue("No free connection identifier" in failure.message.orEmpty(), failure.message)
        assertEquals(16, offering.asked)
        assertEquals(emptyList(), setup.requests)
    }

    /** The application may write to the repository as well. Its context stays, and the server learns of the failure. */
    @Test
    fun anIdentifierThatAnotherWriterTookMeanwhileFailsTheHandshake() = runTest {
        val setup = setup()
        val others = context(ConnectionIdentifier.ofInt(5).bytes)
        setup.beforeAnswer = { count -> if (count == 1) setup.contexts.repository.add(others) }

        val failure = assertFailsWith<EdhocException> { setup.handshake(Offering(5)).runCombined() }

        assertEquals("Connection identifier in use", failure.message)
        assertSame(others, setup.find(5))
        assertEquals(2, setup.requests.size, "message_1 and the error message")
        assertEquals(0, setup.edhoc.pendingSessions())

        // After message_3 the server is done with the session, and an error message would find none.
        setup.contexts.repository.remove(others)
        setup.requests.clear()
        val late = assertFailsWith<EdhocException> { setup.handshake(Offering(5)).run() }
        assertNull(late.errorMessage)
        assertEquals(2, setup.requests.size, "message_1 and message_3")
    }

    /** Whether the context was added before it threw, nobody knows, so it is taken out again. */
    @Test
    fun aRepositoryThatFailsFailsTheHandshakeAndKeepsNothing() = runTest {
        val storage = InMemoryContextRepository()
        val failing = object : MutableSecurityContextRepository by storage {
            var removed = 0

            override suspend fun addIfAbsent(context: SecurityContext): Boolean {
                storage.addIfAbsent(context)
                error("disk full")
            }

            override suspend fun remove(context: SecurityContext): Boolean {
                removed++
                storage.remove(context)
                error("disk still full")
            }
        }
        val setup = Setup(Peers.create(crypto), ClientContexts(failing))

        val failure = assertFailsWith<EdhocException> { setup.handshake(Offering(5)).run() }

        assertEquals(EdhocError.UNSPECIFIED_ERROR, failure.errorCode)
        assertEquals("disk full", failure.cause?.message)
        assertEquals(1, failing.removed)
        assertNull(setup.find(5))
        assertFailsWith<EdhocException>("the C_I is free") { setup.handshake(Offering(5)).run() }
            .let { assertEquals("disk full", it.cause?.message) }
    }

    // --------------------------------------------------------------------------------- with PeerSecurity

    private suspend fun EdhocStack.session(id: Int): EdhocOscoreSession {
        val (session, protection) = handshake(peers.initiatorConfig(connectionIdentifiers = Offering(id))).runCombined()
        security.install(client, base, protection)
        return session
    }

    private suspend fun EdhocStack.clientContext(id: Int): SecurityContext? =
        security.contexts.repository.find(ConnectionIdentifier.ofInt(id).bytes, null)

    /** A new handshake replaces the context of the old one, whose C_I is free then. */
    @Test
    fun aNewProtectionReplacesTheContextOfTheOldOne() = runTest {
        val stack = edhocStack(crypto)
        val first = stack.session(5)
        assertSame(first.oscore, stack.clientContext(5))
        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())

        val failure = assertFailsWith<EdhocException>("5 is in use") { stack.session(5) }
        assertTrue("No free connection identifier" in failure.message.orEmpty(), failure.message)
        val second = stack.session(6)

        assertNull(stack.clientContext(5))
        assertSame(second.oscore, stack.clientContext(6))
        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())
        assertSame(stack.session(5).oscore, stack.clientContext(5))

        stack.security.remove(stack.security.install(stack.client, stack.base, OscoreClient(context(byteArrayOf(9)))))
        assertNull(stack.clientContext(5))
        assertNull(stack.clientContext(9))
        stack.close()
    }

    /** One server under two addresses, or over two transports, may have one protection for both. */
    @Test
    fun aContextStaysAsLongAsOnePeerHasIt() = runTest {
        val security = PeerSecurity()
        val repository = security.contexts.repository
        val context = context(byteArrayOf(5))
        val other = Endpoint.Udp("192.0.2.8", 5683)
        security.install(peer, OscoreClient(context))
        security.install(other, CombinedRequestSecurity(OscoreClient(context), ByteArray(1)))

        security.install(peer, OscoreClient(context(byteArrayOf(6))))
        assertSame(context, repository.find(byteArrayOf(5), null))
        security.install(other, OscoreClient(context))
        assertSame(context, repository.find(byteArrayOf(5), null), "the same one again")
        security.remove(other)
        assertNull(repository.find(byteArrayOf(5), null))
        assertNotNull(repository.find(byteArrayOf(6), null))
    }

    /** `remove` for one server while `install` gives the same context to another: it must not go, or its C_I would be free. */
    @Test
    fun aContextThatAnotherServerGetsWhileItIsRemovedStays() = runTest {
        val mayRemove = CompletableDeferred<Unit>()
        val stored = InMemoryContextRepository()
        val slow = object : MutableSecurityContextRepository by stored {
            override suspend fun remove(context: SecurityContext): Boolean {
                mayRemove.await()
                return stored.remove(context)
            }
        }
        val security = PeerSecurity(contexts = ClientContexts(slow))
        val context = context(byteArrayOf(5))
        val other = Endpoint.Udp("192.0.2.8", 5683)
        security.install(peer, OscoreClient(context))

        val removal = launch { security.remove(peer) }
        runCurrent()
        val installation = launch { security.install(other, OscoreClient(context)) }
        runCurrent()
        mayRemove.complete(Unit)
        removal.join()
        installation.join()
        assertSame(context, stored.find(byteArrayOf(5), null))
    }

    /** A context the application provisioned for one server keeps its Recipient ID from the handshakes with others. */
    @Test
    fun aProvisionedContextOfAnotherServerCounts() = runTest {
        val stack = edhocStack(crypto)
        stack.security.install(peer, OscoreClient(context(ConnectionIdentifier.ofInt(5).bytes)))

        assertFailsWith<EdhocException> { stack.session(5) }
        assertEquals(ConnectionIdentifier.ofInt(6), stack.session(6).ownId)
        stack.close()
    }

    /** What the application wraps is its own affair: its context neither joins the others nor leaves them. */
    @Test
    fun theContextInsideAnotherProtectionIsNotTouched() = runTest {
        val security = PeerSecurity()
        val context = context(byteArrayOf(5))
        val resolving = OscoreClient({ _, _ -> context })
        security.install(peer, resolving)
        assertNull(security.contexts.repository.find(byteArrayOf(5), null))
        security.contexts.repository.addIfAbsent(context)
        security.remove(peer)
        assertSame(context, security.contexts.repository.find(byteArrayOf(5), null))
    }
}
