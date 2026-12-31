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
import dev.kcoap.coap.stack.CoapException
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
        val security = ClientSide(kid, protectsInSameContext = isPassedOn).also { it.scope = scope }
    }

    /** Protects each request with the [context] of that moment, or not at all for null. */
    private class Changing(var context: Context?) : SimpleClientSecurity {
        /** Runs before the next request is protected, after the client asked for its [cacheScope]. */
        var beforeProtecting: () -> Unit = {}

        override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? =
            context.let { if (it == null) CacheScope.Unprotected else it.scope }

        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest? {
            beforeProtecting()
            return context?.security?.protectRequest(request, peer, maxMessageSize)
        }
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

    /** As for the response cache: what went out counts, not what was looked up. */
    @Test
    fun adr0020NobodyJoinsARegistrationThatWentOutInAnotherContext() = runTest {
        for (qBlock in listOf(null, QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, withMessageSecurity = true))) {
            val fixture = StackFixture(this)
            val state = State()
            val server = fixture.server(config) { add(state) }
            val uri = fixture.uri(server, "/state")
            val context = Context(1)
            val security = Changing(context)
            val client = fixture.client(
                CoapClientConfig {
                    this.security = security
                    if (qBlock != null) this.qBlock = qBlock
                },
            )
            val received = List(3) { mutableListOf<String>() }

            security.beforeProtecting = { security.context = Context(2) }
            collect(client, uri, received[0])
            security.beforeProtecting = {}
            security.context = context
            collect(client, uri, received[1])
            collect(client, uri, received[2])
            state.change()

            assertEquals(listOf("0 for kid 2", "1 for kid 2"), received[0])
            val own = listOf("0 for kid 1", "1 for kid 1")
            assertEquals(listOf(own, own), received.drop(1), "with Q-Block: ${qBlock != null}")
            assertEquals(2, state.observerCount)
        }
    }

    /** The registration may bring the context itself (RFC 8613 Appendix B.2). [Changing] stands for that. */
    @Test
    fun rfc7641Section3_1CollectorsShareARegistrationInTheContextItWentOutIn() = runTest {
        for (hasOne in listOf(false, true)) {
            val fixture = StackFixture(this)
            val state = State()
            val server = fixture.server(config) { add(state) }
            val uri = fixture.uri(server, "/state")
            val (before, after) = listOf(Context(1), Context(2))
            val security = Changing(after)
            val client = fixture.client(CoapClientConfig { this.security = security })
            val received = List(3) { mutableListOf<String>() }
            if (hasOne) collect(client, uri, received[0])

            security.context = before
            security.beforeProtecting = { security.context = after }
            collect(client, uri, received[1])
            security.beforeProtecting = {}
            collect(client, uri, received[2])
            state.change()

            val all = listOf("0 for kid 2", "1 for kid 2")
            assertEquals<List<List<String>>>(listOf(if (hasOne) all else emptyList(), all, all), received)
            assertEquals(if (hasOne) 2 else 1, state.observerCount)
        }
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

    /** Like [State], with a body of several blocks that has the kid it is for in every byte. */
    private class LargeState : ObservableResource("state") {
        override val access: AccessPolicy get() = AccessPolicy.Public
        override val notificationType: CoapMessageType get() = CoapMessageType.NON
        private var state = 0

        override suspend fun handleGet(context: RequestContext): CoapResponse {
            val kid = context.securityIdentity?.description?.last() ?: '-'
            return CoapResponse.content("$state" + "$kid".repeat(20_000))
        }

        suspend fun change() {
            state++
            notifyObservers()
            delay(1.seconds)
        }
    }

    /** What of [body] the collector got: its state and the kids it is for. */
    private fun summary(body: String): String = "${body.first()} for ${body.drop(1).toSet().joinToString("")}"

    /** What a collector that began in [first] gets of three states, the last one after a change to kid 2. */
    private suspend fun TestScope.receivedOverAChange(first: Context?, qBlock: QBlockClientConfig?): List<String> {
        val fixture = StackFixture(this)
        val state = LargeState()
        val server = fixture.server(
            CoapServerConfig(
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
        // Non-confirmable bodies in Q-Block2 need a Continue after every ten blocks (RFC 9177 §4.4).
        val uri = CoapUri.parse(fixture.uri(server, "/state"))
        val request = CoapRequest.Builder(CoapCode.GET, uri).nonConfirmable().build()
        backgroundScope.launch {
            try {
                client.observe(request).collect { received += summary(it.payloadAsText()) }
            } catch (e: CoapException) {
                received += "${e.reason}"
            }
        }
        delay(5.seconds)
        // The first notification to a client is Confirmable, those after it are not.
        state.change()
        delay(5.seconds)

        security.context = Context(2)
        state.change()
        delay(60.seconds)
        return received
    }

    /** RFC 7959 §2.6, RFC 9177 §4.4: the rest of a large notification comes in answer to requests of the client. */
    @Test
    fun rfc7959Section2_6TheRestOfANotificationComesInTheContextOfItsRegistration() = runTest {
        assertEquals(listOf("0 for 1", "1 for 1", "2 for 1"), receivedOverAChange(Context(1), qBlock = null))
        assertEquals(listOf("0 for -", "1 for -", "2 for -"), receivedOverAChange(null, qBlock = null))
    }

    @Test
    fun rfc9177Section4_4TheRestOfANotificationWithQBlockDoesToo() = runTest {
        val qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, withMessageSecurity = true)
        assertEquals(listOf("0 for 1", "1 for 1", "2 for 1"), receivedOverAChange(Context(1), qBlock))
        assertEquals(listOf("0 for -", "1 for -", "2 for -"), receivedOverAChange(null, qBlock))
    }

    /** Failing is the only thing left then: what the new context may see is not for a collector of the old one. */
    @Test
    fun anObservationEndsWhenItsContextCannotFetchTheRest() = runTest {
        val received = receivedOverAChange(Context(1, isPassedOn = false), qBlock = null)
        assertEquals(listOf("0 for 1", "1 for 1", "SECURITY"), received)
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
