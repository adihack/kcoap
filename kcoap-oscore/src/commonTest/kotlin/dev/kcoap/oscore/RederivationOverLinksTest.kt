package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.EndpointResolver
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.RequestFreshness
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.ObserverRemoved
import dev.kcoap.coap.stack.EndpointEventListener
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.common.hexToBytes
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.InMemoryConnections
import dev.kcoap.testkit.InMemoryLink
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield

/**
 * RFC 8613 Appendix B.2 through kcoap's client and server: what an application sees of it, which is nothing where that
 * is safe. Over datagrams and on connections, in virtual time, on every target. `RederivationTest` has the messages.
 */
abstract class RederivationOverLinksTest {
    protected abstract fun link(network: InMemoryNetwork, connections: InMemoryConnections): InMemoryLink

    private val crypto = InstantCrypto(DefaultCryptoBackend())
    private val secret = "0102030405060708090a0b0c0d0e0f10".hexToBytes()
    private val clientParameters = SecurityContextParameters(secret, byteArrayOf(10), byteArrayOf(11))
    private val serverParameters = SecurityContextParameters(secret, byteArrayOf(11), byteArrayOf(10))

    private class Counter : ObservableResource("counter") {
        private var value = 0

        override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content("$value")

        fun change() {
            value++
            notifyObservers()
        }
    }

    private inner class Setup(private val test: TestScope, private val link: InMemoryLink) {
        /** Every message the clients sent and received. */
        val wire = mutableListOf<CoapMessage>()
        val events = mutableListOf<EndpointEvent>()
        val counter = Counter()
        val stored = mutableListOf<ByteArray>()
        var pressed = 0

        /** What a client gets instead of a message to it. */
        var arrival: (CoapMessage) -> CoapMessage = { it }

        /** What goes out in place of a client's message; null when it gets lost. */
        var departure: (CoapMessage) -> CoapMessage? = { it }

        val isOverDatagrams: Boolean get() = link is InMemoryLink.Datagrams

        private var security = startedServer()

        /** Its contexts are gone, as after a restart. */
        private fun startedServer() =
            OscoreServer(ServerRederivation(listOf(serverParameters), crypto, test.testScheduler.timeSource))

        fun restartServer() {
            security = startedServer()
        }

        /** Restarts the server after [count] more responses to a client. */
        fun restartServerAfter(count: Int) {
            var responses = 0
            arrival = { message -> message.also { if (it.isResponse && ++responses == count) restartServer() } }
        }

        suspend fun start() {
            val side = link.server()
            val config = CoapEndpointConfig {
                timeSource = test.testScheduler.timeSource
                random = Random(1)
                reliable = SMALL_MESSAGES
                eventListener = EndpointEventListener { events += it }
            }
            val endpoint = CoapEndpoint(test.backgroundScope, config, side.transport, side.connectors, side.listeners)
            val current = object : ServerMessageSecurity {
                override suspend fun unprotectRequest(request: CoapMessage, peer: Endpoint): UnprotectedRequest? =
                    security.unprotectRequest(request, peer)
            }
            val qBlock = QBlockServerConfig(isEnabled = true, withMessageSecurity = true)
            CoapServer(endpoint, CoapServerConfig(security = current, qBlock = qBlock)) {
                add(counter)
                resource("button") {
                    post {
                        pressed++
                        CoapResponse.changed()
                    }
                }
                resource("door") {
                    freshness = RequestFreshness(within = 30.seconds)
                    post {
                        pressed++
                        CoapResponse.changed()
                    }
                }
                resource("body") {
                    get { CoapResponse.content(stored.last(), ContentFormat.OCTET_STREAM) }
                    put {
                        stored += payload
                        CoapResponse.changed()
                    }
                    post {
                        stored += payload
                        CoapResponse.changed()
                    }
                }
            }
        }

        suspend fun client(
            association: ClientRederivation = test.association(),
            echoRetry: Boolean = true,
            qBlock: QBlockMode = QBlockMode.OFF,
        ): CoapClient {
            val side = link.client()
            val recorder = object : MessageInterceptor {
                override fun onSend(to: Endpoint, message: CoapMessage): CoapMessage? =
                    departure(message.also { wire += it })

                override fun onReceive(from: Endpoint, message: CoapMessage): CoapMessage =
                    arrival(message).also { wire += it }
            }
            val config = CoapEndpointConfig {
                timeSource = test.testScheduler.timeSource
                random = Random(2)
                reliable = SMALL_MESSAGES
                interceptors = listOf(recorder)
            }
            val endpoint = CoapEndpoint(test.backgroundScope, config, side.transport, side.connectors, side.listeners)
            val resolver = EndpointResolver { uri -> side.peer(EndpointResolver.Default.resolve(uri)) }
            return CoapClient(endpoint, CoapClientConfig {
                security = OscoreClient(association)
                this.resolver = resolver
                this.echoRetry = echoRetry
                this.qBlock = QBlockClientConfig(qBlock, withMessageSecurity = true, onReliableTransports = true)
            })
        }

        fun uri(path: String): String = link.uri + path

        /** How many requests a client sent since the last call. */
        fun newRequests(): Int = wire.count { it.isRequest }.also { wire.clear() }

        /** Whether the body of 5 blocks since the last call was in Q-Block, where not every block is answered. */
        fun wasInQBlock(): Boolean = (wire.count { it.isResponse } < 5).also { wire.clear() }
    }

    private fun TestScope.association() =
        ClientRederivation(clientParameters, crypto, testScheduler.timeSource)

    private fun test(body: suspend TestScope.(Setup) -> Unit) = runTest {
        val setup = Setup(this, link(InMemoryNetwork(backgroundScope, Random(1)), InMemoryConnections(chunkSize = 7)))
        setup.start()
        body(setup)
    }

    private fun body(size: Int): ByteArray = ByteArray(size) { (it * 7 + it / 253).toByte() }

    private suspend fun unverified(request: suspend () -> Unit) = assertFailsWith<CoapException> { request() }.also {
        assertEquals(CoapException.Reason.UNVERIFIED_RESPONSE, it.reason)
        assertEquals(CoapCode.UNAUTHORIZED, assertNotNull(it.response).code)
    }

    @Test
    fun rfc8613AppendixB2ARequestWithoutStoredStateIsAnsweredAfterOneMoreRoundTrip() = test { setup ->
        val client = setup.client()

        assertEquals(CoapCode.CHANGED, client.post(setup.uri("/button")).code)
        assertEquals(2, setup.newRequests())
        assertEquals(CoapCode.CHANGED, client.post(setup.uri("/button")).code)
        assertEquals(1, setup.newRequests())

        assertEquals(2, setup.pressed, "each POST once")
    }

    @Test
    fun rfc8613AppendixB2ARestartOfEitherSideCostsARoundTrip() = test { setup ->
        setup.stored += body(10)
        val client = setup.client()
        client.get(setup.uri("/body"))
        setup.restartServer()
        setup.newRequests()

        assertContentEquals(body(10), client.get(setup.uri("/body")).payload)
        assertEquals(2, setup.newRequests())
        val restarted = setup.client()
        assertContentEquals(body(10), restarted.get(setup.uri("/body")).payload)
        assertEquals(2, setup.newRequests())
        // One process for each Sender ID: the client that was there before finds its context replaced.
        assertContentEquals(body(10), client.get(setup.uri("/body")).payload)
        assertEquals(2, setup.newRequests())
    }

    /**
     * The answer to a POST says that the server lost the context. It would say so too if somebody had held the response
     * of the server's earlier run back, and sent it a copy of the request now. So the application has to decide.
     */
    @Test
    fun rfc8613AppendixB2APostIsNotRunTwiceByAServerThatRestarted() = test { setup ->
        val client = setup.client()
        client.post(setup.uri("/button"))
        setup.restartServer()

        unverified { client.post(setup.uri("/button")) }
        assertEquals(1, setup.pressed)
        assertEquals(CoapCode.CHANGED, client.post(setup.uri("/button")).code, "the next one works")
        assertEquals(2, setup.pressed)
    }

    /** However long the application waits: an R2 that ran out in the meantime is no dead end (Appendix B.2.1). */
    @Test
    fun rfc8613AppendixB2AClientThatOnlyPostsGetsOverARestart() = test { setup ->
        for (pause in listOf(1.seconds, 60.seconds, 95.seconds, 5.minutes)) {
            val client = setup.client()
            client.post(setup.uri("/button"))
            setup.restartServer()
            setup.pressed = 0

            unverified { client.post(setup.uri("/button")) }
            repeat(3) {
                delay(pause)
                assertEquals(CoapCode.CHANGED, client.post(setup.uri("/button")).code, "one every $pause")
            }
            assertEquals(3, setup.pressed)
        }
    }

    /** Request #2 is the only one that is lost, so it is the only one that fails. */
    @Test
    fun rfc8613AppendixB2ALostRequest2CostsNoOtherRequest() = test { setup ->
        val client = setup.client()
        val request =
            CoapRequest.Builder(CoapCode.POST, CoapUri.parse(setup.uri("/button"))).nonConfirmable().build()
        setup.departure = { message ->
            message.takeUnless { message.isRequest && setup.wire.count { it.isRequest } == 2 }
        }

        val lost = assertFailsWith<CoapException> { client.request(request) }
        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, lost.reason)
        repeat(3) {
            delay(5.minutes)
            assertEquals(CoapCode.CHANGED, client.request(request).code)
        }
        assertEquals(3, setup.pressed)
    }

    @Test
    fun rfc8613AppendixB2RequestsAtTheSameTimeAllGetTheirAnswers() = test { setup ->
        val client = setup.client()

        val codes = List(6) { async { client.post(setup.uri("/button")).code } }.awaitAll()

        assertEquals(List(6) { CoapCode.CHANGED }, codes)
        assertEquals(6, setup.pressed)
    }

    /** RFC 7959 §2.5: a server that restarts keeps nothing of an upload, so it begins again in the new context. */
    @Test
    fun rfc8613AppendixB2AnUploadInBlocksBeginsAgainAfterARestart() = test { setup ->
        val client = setup.client()
        val big = body(5_000)
        val uploads = listOf<suspend () -> CoapResponse>(
            { client.put(setup.uri("/body"), big) },
            { client.post(setup.uri("/body"), big) },
        )
        for (upload in uploads) {
            assertEquals(CoapCode.CHANGED, upload().code)
            val requests = setup.newRequests()

            setup.restartServerAfter(2)
            assertEquals(CoapCode.CHANGED, upload().code, "with a restart after the second block")

            assertTrue(setup.newRequests() in requests + 1..requests + 4, "not much more than the $requests without")
        }
        assertEquals(4, setup.stored.size)
        setup.stored.forEach { assertContentEquals(big, it) }

        setup.restartServerAfter(2)
        assertContentEquals(big, client.get(setup.uri("/body")).payload, "a download as well")
    }

    /** RFC 7641: the first request may be a registration. It lasts as long as the context, and ends without a word. */
    @Test
    fun rfc8613AppendixB2AnObservationLastsAsLongAsItsContext() = test { setup ->
        val association = association()
        val client = setup.client(association)
        val values = mutableListOf<String>()
        backgroundScope.launch { client.observe(setup.uri("/counter")).collect { values += it.payloadAsText() } }
        delay(1.seconds)
        setup.counter.change()
        delay(1.seconds)
        assertEquals(listOf("0", "1"), values)

        association.renew()
        setup.stored += body(10)
        client.get(setup.uri("/body"))
        setup.wire.clear()
        setup.counter.change()
        delay(1.seconds)

        assertEquals(0, setup.counter.observerCount)
        val removed = setup.events.filterIsInstance<ObserverRemoved>().single()
        assertEquals(ObserverRemoved.Reason.SECURITY_CONTEXT_GONE, removed.reason)
        assertEquals(emptyList(), setup.wire, "the client is not told")
        assertEquals(listOf("0", "1"), values)

        // RFC 8613 Appendix B.1.3: it registers again, with a new Notification Number.
        val again = mutableListOf<String>()
        backgroundScope.launch { client.observe(setup.uri("/counter")).collect { again += it.payloadAsText() } }
        delay(1.seconds)
        setup.counter.change()
        delay(1.seconds)
        assertEquals(listOf("2", "3"), again)
        assertEquals(listOf("0", "1"), values, "nothing on the registration before")
    }

    /**
     * RFC 7641 §3.1: a client MUST NOT register more than once. The registration that brings the context goes out in
     * another one than its collector found, and it is the one that later collectors join.
     */
    @Test
    fun rfc7641Section3_1CollectorsShareTheRegistrationThatBroughtTheContext() = test { setup ->
        val client = setup.client()
        val collected = List(3) { mutableListOf<String>() }
        for (values in collected) {
            backgroundScope.launch { client.observe(setup.uri("/counter")).collect { values += it.payloadAsText() } }
            delay(1.seconds)
        }
        assertEquals(1, setup.counter.observerCount)

        setup.counter.change()
        delay(1.seconds)

        assertEquals(List(3) { listOf("0", "1") }, collected)
    }

    /** RFC 9175 §2.3: a resource that wants fresh requests asks once more, and the client answers both. */
    @Test
    fun rfc8613AppendixB2AResourceMayAskForFreshnessAsWell() = test { setup ->
        assertEquals(CoapCode.CHANGED, setup.client().post(setup.uri("/door")).code)

        assertEquals(3, setup.newRequests())
        assertEquals(1, setup.pressed)
    }

    /** An application that repeats requests itself sees the 4.01, and its next request is request #2. */
    @Test
    fun rfc8613AppendixB2WithoutEchoRetryTheApplicationRepeatsTheRequest() = test { setup ->
        val client = setup.client(echoRetry = false)

        assertEquals(CoapCode.UNAUTHORIZED, client.post(setup.uri("/button")).code)
        assertEquals(CoapCode.CHANGED, client.post(setup.uri("/button")).code)

        assertEquals(1, setup.pressed)
        assertEquals(2, setup.newRequests())
    }

    /** RFC 7967: nobody would hear that the server does not know the context. */
    @Test
    fun rfc7967ASilentRequestFailsUntilThereIsAContext() = test { setup ->
        val client = setup.client()
        val silent = CoapRequest.Builder(CoapCode.POST, CoapUri.parse(setup.uri("/button"))).nonConfirmable().build()

        val refused = assertFailsWith<CoapException> { client.send(silent) }
        assertEquals(CoapException.Reason.SECURITY, refused.reason)
        assertTrue("wants a response first" in refused.message.orEmpty(), refused.message)
        assertEquals(0, setup.newRequests())

        client.post(setup.uri("/button"))
        client.send(silent)
        delay(1.seconds)
        assertEquals(2, setup.pressed)
    }

    /**
     * RFC 7967: over datagrams the ACK of a Confirmable request that wants no response brings the 4.01 (RFC 7252
     * §5.2.1), and the request goes again. Nobody hears of it on a connection, or when the request is Non-confirmable.
     */
    @Test
    fun rfc7967AConfirmableSilentRequestGoesAgainWhereItsAckSaysThatTheContextIsLost() = test { setup ->
        val client = setup.client()
        client.post(setup.uri("/button"))
        setup.restartServer()
        val silent = CoapRequest.Builder(CoapCode.PUT, CoapUri.parse(setup.uri("/body")))
            .apply { payload = body(10) }.build()

        repeat(3) { assertNull(client.send(silent)) }
        delay(1.seconds)

        assertEquals(if (setup.isOverDatagrams) 3 else 0, setup.stored.size)
    }

    /** Each upload after the one that finds the server restarted works, whatever the pause. */
    @Test
    fun rfc9177Section4_3AClientThatOnlyUploadsGetsOverARestart() = test { setup ->
        val client = setup.client(qBlock = QBlockMode.ASSUME_SUPPORTED)
        client.post(setup.uri("/button"))
        for (pause in listOf(1.seconds, 5.minutes)) {
            setup.stored.clear()
            setup.restartServer()
            assertFailsWith<CoapException> { client.put(setup.uri("/body"), body(20_000)) }
            assertEquals(emptyList(), setup.stored)

            repeat(3) {
                delay(pause)
                assertEquals(CoapCode.CHANGED, client.put(setup.uri("/body"), body(20_000)).code, "one every $pause")
            }
            assertEquals(3, setup.stored.size)
        }
    }

    /**
     * RFC 9177 §4.3: the blocks of a body do not wait for each other, so none of them can be request #1. Any other
     * request brings the context: one before, one that is under way, or the probe that asks whether the server has
     * Q-Block. Without one the body goes in the blocks of RFC 7959, the first of which brings it.
     */
    @Test
    fun rfc9177Section4_3AQBlockBodyNeedsAContextFirst() = test { setup ->
        val big = body(5_000)
        val association = association()
        val client = setup.client(association, qBlock = QBlockMode.ASSUME_SUPPORTED)
        assertEquals(CoapCode.CHANGED, client.put(setup.uri("/body"), big).code)
        assertEquals(false, setup.wasInQBlock(), "RFC 7959")
        assertEquals(CoapCode.CHANGED, client.put(setup.uri("/body"), big).code)
        assertEquals(true, setup.wasInQBlock())
        assertContentEquals(big, client.get(setup.uri("/body")).payload)

        association.renew()
        assertContentEquals(big, client.get(setup.uri("/body")).payload, "a request for a body is one message")
        association.renew()
        setup.newRequests()
        val underWay = async { client.post(setup.uri("/button")).code }
        while (setup.wire.none { it.isRequest }) yield()
        assertEquals(CoapCode.CHANGED, client.put(setup.uri("/body"), big).code)
        assertEquals(CoapCode.CHANGED, underWay.await())

        assertEquals(true, setup.wasInQBlock())

        assertEquals(CoapCode.CHANGED, setup.client(qBlock = QBlockMode.PROBE).put(setup.uri("/body"), big).code)
        assertEquals(true, setup.wasInQBlock())
        assertEquals(4, setup.stored.size)
        setup.stored.forEach { assertContentEquals(big, it) }
    }

    /** The server has none of the blocks any more, and the client does not begin again with a Q-Block body. */
    @Test
    fun rfc9177Section4_3ARestartEndsAQBlockUpload() = test { setup ->
        val client = setup.client(qBlock = QBlockMode.ASSUME_SUPPORTED)
        client.post(setup.uri("/button"))
        setup.restartServerAfter(1)
        client.post(setup.uri("/button"))

        val failure = assertFailsWith<CoapException> { client.put(setup.uri("/body"), body(20_000)) }

        assertEquals(CoapException.Reason.SECURITY, failure.reason, failure.message)
        assertEquals(emptyList(), setup.stored)
        assertEquals(CoapCode.CHANGED, client.put(setup.uri("/body"), body(20_000)).code)
    }

    /** RFC 8613 §8.2: what came without protection may be anybody's, so the client keeps its context. */
    @Test
    fun rfc8613AppendixB2AnUnprotectedErrorStartsNothing() = test { setup ->
        val client = setup.client()
        client.post(setup.uri("/button"))
        setup.newRequests()
        setup.arrival = { response ->
            response.toBuilder().apply {
                code = CoapCode.UNAUTHORIZED
                replaceOptions(OptionSet.EMPTY)
                payload = ByteArray(0)
            }.build()
        }
        unverified { client.post(setup.uri("/button")) }
        assertEquals(1, setup.newRequests())
        setup.arrival = { it }

        assertEquals(CoapCode.CHANGED, client.post(setup.uri("/button")).code)
        assertEquals(1, setup.newRequests(), "in the same context")
    }

    private companion object {
        /** So that a body goes in blocks on a connection, too. */
        val SMALL_MESSAGES = ReliableTransportConfig(maxMessageSize = 1152)
    }
}

/** [RederivationOverLinksTest] over datagrams (RFC 7252). */
class RederivationOverDatagramsTest : RederivationOverLinksTest() {
    override fun link(network: InMemoryNetwork, connections: InMemoryConnections): InMemoryLink =
        InMemoryLink.Datagrams(network)
}

/** [RederivationOverLinksTest] on connections (RFC 8323). */
class RederivationOverConnectionsTest : RederivationOverLinksTest() {
    override fun link(network: InMemoryNetwork, connections: InMemoryConnections): InMemoryLink =
        InMemoryLink.Connections(connections)
}
