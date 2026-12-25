package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.EdhocException
import dev.kcoap.edhoc.EdhocInitiator
import dev.kcoap.edhoc.EdhocPeerErrorException
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.SequenceNumberStore
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlinx.coroutines.test.runTest

/**
 * What JavaScript throws, a TypeError or a DOMException, is neither an Exception nor an Error to Kotlin. From a store
 * over IndexedDB or a listener it is a failure of that side like any other: answered, and an `EdhocException` to the
 * client's caller.
 */
class NativeErrorTest {
    private class NativeError : Throwable("the database is gone")

    private val crypto = InstantCrypto(DefaultCryptoBackend())
    private val peer = Endpoint.Udp("192.0.2.7", 5683)
    private val server = CoapUri.parse("coap://192.0.2.1/edhoc")

    private val failing = object : SequenceNumberStore {
        override suspend fun load(contextName: String): Long? = null

        override suspend fun store(contextName: String, limit: Long) = throw NativeError()
    }

    @Test
    fun aStoreThatThrowsOneOnTheServerIsAnsweredAsAServerError() = runTest {
        val peers = Peers.create(crypto)
        val edhoc = EdhocServer(peers.responderConfig(), crypto, InMemoryContextRepository(), sequenceStore = failing)
        val responses = mutableListOf<CoapResponse>()
        assertFailsWith<EdhocPeerErrorException> {
            EdhocClientHandshake(peers.initiatorConfig(), crypto, server) { edhoc.handle(it.payload, peer, null).also(responses::add) }.run()
        }
        assertEquals(CoapCode.INTERNAL_SERVER_ERROR, responses.last().code)
        assertEquals(0, edhoc.pendingSessions())
    }

    @Test
    fun aStoreThatThrowsOneOnTheClientFailsTheHandshake() = runTest {
        val peers = Peers.create(crypto)
        val edhoc = EdhocServer(peers.responderConfig(), crypto, InMemoryContextRepository())
        val failure = assertFailsWith<EdhocException> {
            EdhocClientHandshake(peers.initiatorConfig(), crypto, server, sequenceStore = failing) { edhoc.handle(it.payload, peer, null) }.run()
        }
        // The EDHOC exception, OSCORE's, and the exception that stands for the Throwable.
        assertIs<NativeError>(assertNotNull(assertNotNull(failure.cause).cause).cause)
    }

    @Test
    fun anEventListenerThatThrowsOneStopsNoSession() = runTest {
        val peers = Peers.create(crypto)
        var events = 0
        val edhoc = EdhocServer(
            peers.responderConfig(), crypto, InMemoryContextRepository(), maxPendingSessions = 1,
            addressVerificationThreshold = NEVER, eventListener = { events++; throw NativeError() },
        )
        EdhocClientHandshake(peers.initiatorConfig(), crypto, server) { edhoc.handle(it.payload, peer, null) }.run()
        val abandoned = EdhocInitiator(peers.initiatorConfig(), crypto)
        edhoc.handle(EdhocOverCoap.message1Request(server, abandoned.createMessage1()).payload, peer, null)
        val refused = EdhocInitiator(peers.initiatorConfig(), crypto)
        edhoc.handle(EdhocOverCoap.message1Request(server, refused.createMessage1()).payload, peer, null)
        assertEquals(1, edhoc.pendingSessions())
        assertEquals(true, events > 0, "the listener ran")
    }
}
