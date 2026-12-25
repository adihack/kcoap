package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/** Observations of a client whose security context changes, as with a new EDHOC handshake. */
class ObservationContextTest {
    /** A security context, which is an identity of its own on the server. A [scope] of null is one that nobody tells. */
    private class Context(kid: Byte, val scope: CacheScope? = CacheScope(), isPassedOn: Boolean = true) {
        val security = ClientSide(kid, protectsInSameContext = isPassedOn)
    }

    /** Protects each request with the [context] of that moment, or not at all for null. */
    private class Changing(var context: Context?) : SimpleClientSecurity {
        override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? =
            context.let { if (it == null) CacheScope.Unprotected else it.scope }

        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest? = context?.security?.protectRequest(request, peer, maxMessageSize)
    }

    /** Answers with its state and for whom it ran: "0 for kid 1", or "0 for null" without message security. */
    private class State : ObservableResource("state") {
        override val access: AccessPolicy get() = AccessPolicy.Public
        private var state = 0

        override suspend fun handleGet(context: RequestContext): CoapResponse =
            CoapResponse.content("$state for ${context.securityIdentity?.description}")

        suspend fun change() {
            state++
            notifyObservers()
            delay(1.seconds)
        }
    }

    private val config = CoapServerConfig(security = ServerSide(kids = setOf(1, 2)))

    /** Collects [uri] in the background into [received]. */
    private suspend fun TestScope.collect(client: CoapClient, uri: String, received: MutableList<String>): Job {
        val job = backgroundScope.launch { client.observe(uri).collect { received += it.payloadAsText() } }
        delay(1.seconds)
        return job
    }

    @Test
    fun adr0020ACollectorUnderANewContextRegistersAnew() = runTest {
        val fixture = StackFixture(this)
        val state = State()
        val server = fixture.server(config) { add(state) }
        val uri = fixture.uri(server, "/state")
        val security = Changing(Context(1))
        val client = fixture.client(CoapClientConfig { this.security = security })
        val old = mutableListOf<String>()
        val new = mutableListOf<String>()
        val late = mutableListOf<String>()

        collect(client, uri, old)
        state.change()
        security.context = Context(2)
        collect(client, uri, new)
        state.change()
        collect(client, uri, late)

        assertEquals(listOf("0 for kid 1", "1 for kid 1", "2 for kid 1"), old)
        assertEquals(listOf("1 for kid 2", "2 for kid 2"), new, "nothing of what the old context may see")
        assertEquals(listOf("2 for kid 2"), late)
        assertEquals(2, state.observerCount, "RFC 7641 §3.1: one registration for all collectors of a context")
    }

    @Test
    fun rfc7641Section3_1CollectorsShareARegistrationWhenNobodyTellsTheContext() = runTest {
        val fixture = StackFixture(this)
        val state = State()
        val server = fixture.server(config) { add(state) }
        val client = fixture.client(CoapClientConfig { security = Changing(Context(1, scope = null)) })
        val received = List(2) { mutableListOf<String>() }

        for (list in received) collect(client, fixture.uri(server, "/state"), list)
        state.change()

        assertEquals(List(2) { listOf("0 for kid 1", "1 for kid 1") }, received)
        assertEquals(1, state.observerCount)
    }

    /**
     * Observes under [first] over a connection, goes on under another context and stops collecting. Returns how many
     * observers the server has then.
     */
    private suspend fun TestScope.observersAfterAChange(first: Context?, qBlock: QBlockClientConfig?): Int {
        val fixture = ReliableFixture(this, chunkSize = 4096)
        val state = State()
        fixture.server(
            config = CoapServerConfig(
                security = ServerSide(kids = setOf(1, 2)),
                qBlock = QBlockServerConfig(isEnabled = qBlock != null, withMessageSecurity = true),
            ),
        ) { add(state) }
        val security = Changing(first)
        val client = fixture.client(
            CoapClientConfig {
                this.security = security
                qBlock?.let { this.qBlock = it }
            },
        )
        val received = mutableListOf<String>()
        val collector = collect(client, fixture.uri("/state"), received)
        security.context = Context(2)
        state.change()
        assertEquals(2, received.size)
        assertEquals(1, state.observerCount)

        collector.cancel()
        delay(1.seconds)

        assertEquals(CoapCode.CONTENT, client.get(fixture.uri("/state")).code, "the connection is still open")
        return state.observerCount
    }

    @Test
    fun rfc8323Section7_4ADeregistrationGoesOutInTheContextOfItsRegistration() = runTest {
        val qBlock = QBlockClientConfig(
            QBlockMode.ASSUME_SUPPORTED,
            onReliableTransports = true,
            withMessageSecurity = true,
        )
        for (first in listOf(Context(1), null)) {
            for (config in listOf(null, qBlock)) {
                val name = "registered in a context: ${first != null}, with Q-Block: ${config != null}"
                assertEquals(0, observersAfterAChange(first, config), name)
            }
        }
    }

    /** What [ProtectedRequest.protectInSameContext] returning null means: the request goes the way of every other. */
    @Test
    fun aLayerThatCannotUseTheOldContextProtectsTheDeregistrationLikeAnyRequest() = runTest {
        assertEquals(1, observersAfterAChange(Context(1, isPassedOn = false), qBlock = null))
    }
}
