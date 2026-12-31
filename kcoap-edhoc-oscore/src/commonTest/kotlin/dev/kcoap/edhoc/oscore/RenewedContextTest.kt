package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.server.CoapResource
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.ConnectionIdentifier
import dev.kcoap.edhoc.ConnectionIdentifierProvider
import dev.kcoap.edhoc.EdhocInitiator
import dev.kcoap.edhoc.EdhocResponder
import dev.kcoap.edhoc.EdhocSession
import dev.kcoap.edhoc.oscore.EdhocStack.Companion.edhocStack
import dev.kcoap.oscore.EphemeralSequenceNumberStore
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.MutableSecurityContextRepository
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.oscore.SecurityContextParameters
import dev.kcoap.testkit.InMemoryLink
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.LinkConditions
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotSame
import kotlin.test.assertSame
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest

/**
 * A peer that gets new keys has its old OSCORE context replaced, on both sides: after a new handshake, by
 * [OneContextPerCredential] on the server and [PeerSecurity.install] on the client, and after EDHOC_KeyUpdate
 * (RFC 9528 Appendix H).
 */
class RenewedContextTest {
    private val crypto = InstantCrypto(DefaultCryptoBackend())

    private suspend fun MutableSecurityContextRepository.has(context: SecurityContext): Boolean =
        find(context.recipientId, context.idContext) === context

    private fun id(value: Int) = ConnectionIdentifierProvider.fixed(ConnectionIdentifier.ofInt(value))

    /** A session of the client of [peers], message_1 to message_3, as the server has it, with [ownId] for its C_R. */
    private suspend fun session(peers: Peers, ownId: Int): EdhocSession {
        val initiator = EdhocInitiator(peers.initiatorConfig(connectionIdentifiers = id(-1)), crypto)
        val responder = EdhocResponder(peers.responderConfig().withConnectionIdentifiers(id(ownId)), crypto)
        responder.processMessage1(initiator.createMessage1())
        initiator.processMessage2(responder.createMessage2())
        val (message3, _) = initiator.createMessage3()
        return responder.processMessage3(message3)
    }

    private suspend fun EdhocSessionListener.establish(
        session: EdhocSession,
        contexts: MutableSecurityContextRepository,
    ): SecurityContext {
        val context = session.oscoreContext(crypto)
        contexts.add(context)
        onEstablished(session, context)
        return context
    }

    @Test
    fun aNewHandshakeReplacesTheContextOnBothSides() = runTest {
        val established = mutableListOf<SecurityContext>()
        val stack = edhocStack(crypto, edhoc = { peers, contexts ->
            val listener = OneContextPerCredential(contexts) { _, context -> established += context }
            EdhocServer(peers.responderConfig(), crypto, contexts, listener = listener)
        })
        var state = 0
        val counter = object : ObservableResource("counter") {
            override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content("$state")
        }
        stack.server.add(counter)
        val ofClient = stack.security.contexts.repository
        val (old, oldProtection) = stack.handshake().runCombined()
        stack.security.install(stack.client, stack.base, oldProtection)
        val values = mutableListOf<String>()
        backgroundScope.launch {
            stack.client.observe(stack.uri("/counter")).collect { values += it.payloadAsText() }
        }
        delay(1.seconds)
        assertEquals(listOf("0"), values)

        stack.startCombined()
        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())

        assertEquals(2, established.size)
        assertEquals(listOf(false, true), established.map { stack.contexts.has(it) })
        assertEquals(false, ofClient.has(old.oscore))
        // What was made with the old context ends with it.
        state = 1
        counter.notifyObservers()
        delay(1.seconds)
        assertEquals(listOf("0"), values)
        assertEquals(0, counter.observerCount)
        stack.security.install(stack.client, stack.base, OscoreClient(old.oscore))
        assertFailsWith<Exception> { stack.client.get(stack.uri("/lights")) }
        stack.close()
    }

    /** Also where the client may send unprotected requests: the body was given to a protected call. */
    @Test
    fun anUploadDoesNotGoOnInPlaintextOnceTheProtectionIsRemoved() = runTest {
        val network = InMemoryNetwork(backgroundScope, Random(1))
        network.conditions = LinkConditions(latency = 20.milliseconds)
        val stack = edhocStack(crypto, InMemoryLink.Datagrams(network), allowUnprotected = true)
        val peer = stack.security.install(stack.client, stack.base, stack.handshake().runCombined().security)
        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())

        val upload = async { runCatching { stack.client.put(stack.uri("/firmware"), ByteArray(5000)) } }
        delay(50.milliseconds)
        stack.security.remove(peer)
        val failure = upload.await().exceptionOrNull()

        assertEquals(emptyList(), stack.requests().filter { it.options.path == "/firmware" })
        assertEquals(CoapException.Reason.SECURITY, assertIs<CoapException>(failure).reason)
        stack.close()
    }

    /**
     * The server takes the rest of a body from the identity that began it (ADR 0008), so the client goes on in the old
     * context. Where the server dropped that, the client begins the body again in the new one.
     */
    @Test
    fun aBodyUnderWayDuringANewHandshakeArrives() = runTest {
        for (isKept in listOf(true, false)) {
            val network = InMemoryNetwork(backgroundScope, Random(1))
            network.conditions = LinkConditions(latency = 20.milliseconds)
            val stack = edhocStack(crypto, InMemoryLink.Datagrams(network), edhoc = { peers, contexts ->
                val listener = if (isKept) EdhocSessionListener { _, _ -> } else OneContextPerCredential(contexts)
                EdhocServer(peers.responderConfig(), crypto, contexts, listener = listener)
            })
            stack.startCombined()
            assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())

            val upload = async { stack.client.put(stack.uri("/firmware"), ByteArray(50_000)) }
            delay(50.milliseconds)
            stack.startCombined()
            assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())
            assertEquals(true, upload.isActive, "the new context is in use before the body has ended")

            assertEquals(CoapCode.CHANGED, upload.await().code)
            assertEquals(listOf(50_000), stack.stored.map { it.size })
            stack.close()
        }
    }

    @Test
    fun eachCredentialHasAContextOfItsOwn() = runTest {
        val contexts = InMemoryContextRepository()
        val listener = OneContextPerCredential(contexts)
        val peers = Peers.create(crypto)

        val old = listener.establish(session(peers, ownId = 1), contexts)
        val other = listener.establish(session(Peers.create(crypto), ownId = 2), contexts)
        val new = listener.establish(session(peers, ownId = 3), contexts)

        assertEquals(listOf(false, true, true), listOf(old, other, new).map { contexts.has(it) })
        assertEquals(2, listener.size())
    }

    /** As the README shows it: the answer to "rekey" was lost, so the client runs EDHOC again. */
    @Test
    fun rfc9528AppendixHAContextFromAKeyUpdateIsReplacedToo() = runTest {
        val contexts = InMemoryContextRepository()
        val listener = OneContextPerCredential(contexts)
        val peers = Peers.create(crypto)
        val session = session(peers, ownId = 1)
        val old = listener.establish(session, contexts)
        session.keyUpdate(crypto.randomBytes(16))
        val updated = session.oscoreContext(crypto)
        contexts.remove(old)
        contexts.addIfAbsent(updated)

        val new = listener.establish(session(peers, ownId = 2), contexts)

        assertEquals(listOf(false, true), listOf(updated, new).map { contexts.has(it) })
    }

    /** The same for a client that comes back with a renewed token, which is another credential of the same client. */
    @Test
    fun aContextFromAKeyUpdateIsReplacedByThatOfARenewedCredential() = runTest {
        val contexts = InMemoryContextRepository()
        val listener = OneContextPerCredential(contexts, clientOf = { "device-17" })
        val session = session(Peers.create(crypto), ownId = 1)
        val old = listener.establish(session, contexts)
        session.keyUpdate(crypto.randomBytes(16))
        val updated = session.oscoreContext(crypto)
        contexts.remove(old)
        contexts.addIfAbsent(updated)

        val new = listener.establish(session(Peers.create(crypto), ownId = 2), contexts)

        assertEquals(listOf(false, true), listOf(updated, new).map { contexts.has(it) })
    }

    /** A Recipient ID that the repository gave to another client since is that client's. */
    @Test
    fun theContextOfAnotherClientWithTheSameRecipientIdStays() = runTest {
        val contexts = InMemoryContextRepository()
        val listener = OneContextPerCredential(contexts)
        val peers = Peers.create(crypto)
        contexts.remove(listener.establish(session(peers, ownId = 1), contexts))
        val other = listener.establish(session(Peers.create(crypto), ownId = 1), contexts)

        listener.establish(session(peers, ownId = 2), contexts)

        assertEquals(true, contexts.has(other))
    }

    /** The same for one that is not from EDHOC, so that nobody's credential is behind it. */
    @Test
    fun aContextOfTheApplicationWithTheSameRecipientIdStays() = runTest {
        val contexts = InMemoryContextRepository()
        val listener = OneContextPerCredential(contexts)
        val peers = Peers.create(crypto)
        val old = listener.establish(session(peers, ownId = 1), contexts)
        contexts.remove(old)
        val provisioned = SecurityContext.derive(
            SecurityContextParameters(ByteArray(16) { 1 }, senderId = byteArrayOf(9), recipientId = old.recipientId),
            crypto, EphemeralSequenceNumberStore(),
        )
        contexts.add(provisioned)

        listener.establish(session(peers, ownId = 2), contexts)

        assertEquals(true, contexts.has(provisioned))
    }

    /** The repository dropped the old context, and the new one got its Recipient ID. */
    @Test
    fun aNewContextWithTheIdentifiersOfTheOldOneStays() = runTest {
        val contexts = InMemoryContextRepository()
        val listener = OneContextPerCredential(contexts)
        val peers = Peers.create(crypto)
        contexts.remove(listener.establish(session(peers, ownId = 1), contexts))

        val new = listener.establish(session(peers, ownId = 1), contexts)

        assertEquals(true, contexts.has(new))
    }

    /** The keys of clients that are gone are not kept for ever. */
    @Test
    fun contextsThatTheRepositoryDroppedAreForgotten() = runTest {
        val contexts = InMemoryContextRepository()
        val listener = OneContextPerCredential(contexts)
        repeat(40) {
            val context = listener.establish(session(Peers.create(crypto), ownId = 1), contexts)
            contexts.remove(context)
        }
        assertEquals(8, listener.size(), "16 at most, then those since the last time it was full")
    }

    /** The look for those that are gone leaves the others alone, so each is still replaced when its client is back. */
    @Test
    fun contextsInUseAreNotForgotten() = runTest {
        val contexts = InMemoryContextRepository()
        val listener = OneContextPerCredential(contexts)
        val clients = List(20) { Peers.create(crypto) }
        val old = clients.mapIndexed { i, peers -> listener.establish(session(peers, ownId = i), contexts) }
        assertEquals(20, listener.size())
        assertEquals(old.map { true }, old.map { contexts.has(it) })

        listener.establish(session(clients.first(), ownId = 20), contexts)

        assertEquals(old.map { it !== old.first() }, old.map { contexts.has(it) })
    }

    @Test
    fun aContextThatCannotBeRemovedFailsTheHandshakeAndIsTriedAgain() = runTest {
        val storage = InMemoryContextRepository()
        var isBroken = false
        val contexts = object : MutableSecurityContextRepository by storage {
            override suspend fun remove(context: SecurityContext): Boolean {
                if (isBroken) error("disk full")
                return storage.remove(context)
            }
        }
        val peers = Peers.create(crypto)
        val listener = OneContextPerCredential(contexts)
        val old = listener.establish(session(peers, ownId = 1), contexts)
        val second = session(peers, ownId = 2)
        val third = session(peers, ownId = 3)
        isBroken = true
        assertFailsWith<IllegalStateException> { listener.onEstablished(second, second.oscoreContext(crypto)) }
        isBroken = false
        listener.onEstablished(third, third.oscoreContext(crypto))
        assertEquals(false, storage.has(old))
    }

    /**
     * RFC 9528 Appendix H: "The change of PRK_out causes a change to PRK_exporter, which enables the derivation of new
     * application keys superseding the old ones, using EDHOC_Exporter", and "The Initiator and Responder need to agree on
     * the context". As the README shows it: a request under the old context agrees on it, and both sides go on with a
     * context derived anew, whose identifiers are the same.
     */
    @Test
    fun rfc9528AppendixHKeyUpdateGivesBothSidesNewContexts() = runTest {
        lateinit var sessionOfServer: EdhocSession
        lateinit var contextOfServer: SecurityContext
        val stack = edhocStack(crypto, edhoc = { peers, contexts ->
            EdhocServer(
                peers.responderConfig(), crypto, contexts, keepsSessionKeys = true,
                listener = { session, context ->
                    sessionOfServer = session
                    contextOfServer = context
                },
            )
        })
        stack.server.add(object : CoapResource("rekey") {
            override suspend fun handlePost(context: RequestContext): CoapResponse {
                sessionOfServer.keyUpdate(context.payload)
                val fresh = sessionOfServer.oscoreContext(crypto)
                stack.contexts.remove(contextOfServer)
                check(stack.contexts.addIfAbsent(fresh))
                contextOfServer = fresh
                return CoapResponse.changed() // Still under the old context, as the request was.
            }
        })
        val (session, protection) = stack.handshake(keepsSessionKeys = true).runCombined()
        stack.security.install(stack.client, stack.base, protection)

        val oldSecret = session.edhoc.oscoreMasterSecret()
        val context = crypto.randomBytes(16)
        assertEquals(CoapCode.CHANGED, stack.client.post(stack.uri("/rekey"), context).code)
        session.edhoc.keyUpdate(context)
        val fresh = session.edhoc.oscoreContext(crypto)
        stack.security.install(stack.client, stack.base, OscoreClient(fresh))

        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())
        assertNotSame(session.oscore, fresh)
        assertContentEquals(session.oscore.recipientId, fresh.recipientId)
        assertSame(fresh, stack.security.contexts.repository.find(fresh.recipientId, null))
        assertContentEquals(session.edhoc.oscoreMasterSecret(), sessionOfServer.oscoreMasterSecret())
        assertEquals(false, oldSecret.contentEquals(session.edhoc.oscoreMasterSecret()))
        // The old keys are of no use any more.
        stack.security.install(stack.client, stack.base, OscoreClient(session.oscore))
        assertFailsWith<Exception> { stack.client.get(stack.uri("/lights")) }
        stack.close()
    }
}
