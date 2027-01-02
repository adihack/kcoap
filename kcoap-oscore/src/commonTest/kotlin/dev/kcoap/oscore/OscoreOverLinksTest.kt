package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOption
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.asBodySource
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.EndpointResolver
import dev.kcoap.coap.codec.OptionCodec
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.RequestFreshness
import dev.kcoap.coap.security.SecurityIdentity
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.ObserverRemoved
import dev.kcoap.coap.stack.EndpointEventListener
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.common.ByteArrayBuilder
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
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * OSCORE (RFC 8613) through kcoap's client and server behaves the same on every link: each test runs once over
 * datagrams ([OscoreOverDatagramsTest]) and once on connections ([OscoreOverConnectionsTest]), on
 * kcoap-testkit's [InMemoryNetwork] and [InMemoryConnections] and virtual time, on every target. OSCORE sits
 * above the link (RFC 8613 Figure 1; ADR 0005), so a protected request, inner Block-wise both ways, protected
 * notifications, the Echo freshness challenge of a restarted server, a resource that asks for fresh requests, the
 * default access policy and an unprotected error all go through the same code on both.
 */
abstract class OscoreOverLinksTest {
    /** The link under test, on [network] or on [connections]. */
    protected abstract fun link(network: InMemoryNetwork, connections: InMemoryConnections): InMemoryLink

    // Real cryptography under CoAP timers: on WebCrypto it must not let virtual time run.
    private val crypto = InstantCrypto(DefaultCryptoBackend())
    private val secret = "0102030405060708090a0b0c0d0e0f10".hexToBytes()
    private val clientParameters = SecurityContextParameters(secret, senderId = byteArrayOf(0x0a), recipientId = byteArrayOf(0x0b))
    private val serverParameters = SecurityContextParameters(secret, senderId = byteArrayOf(0x0b), recipientId = byteArrayOf(0x0a))

    private class Counter : ObservableResource("counter") {
        var value = 0
            private set

        override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content("$value")

        fun change() {
            value++
            notifyObservers()
        }
    }

    /** Opens for every POST to `/door`, which has to be fresh, and to `/hatch`, which has not. */
    private class Door {
        var opened = 0
        var hatchOpened = 0
    }

    /** A protected server and a client on one link; [wire] holds the messages the client sent and received, as on the link. */
    private class Setup(
        val link: InMemoryLink,
        val server: CoapServer,
        val side: InMemoryLink.Side,
        val endpointConfig: CoapEndpointConfig,
        val counter: Counter,
        val repository: MutableSecurityContextRepository,
        val events: List<EndpointEvent>,
        val seen: List<SecurityIdentity?>,
        val stored: List<ByteArray>,
        val door: Door,
    ) {
        val wire = mutableListOf<CoapMessage>()

        /** Whether someone on the path stops what the client sends, and what they stopped. */
        var isHeldBack: (CoapMessage) -> Boolean = { false }
        val heldBack = mutableListOf<CoapMessage>()

        fun uri(path: String): String = link.uri + path

        /** Why observers were removed, in order. */
        val removals: List<ObserverRemoved.Reason> get() = events.filterIsInstance<ObserverRemoved>().map { it.reason }

        /** The responses that came on the wire since the last call. */
        fun newResponses(): List<CoapMessage> = wire.filter { it.isResponse }.also { wire.clear() }

        /** A client on a new endpoint with [security]. */
        suspend fun client(scope: CoroutineScope, security: ClientMessageSecurity?, echoRetry: Boolean = true): CoapClient {
            val clientSide = link.client()
            val recorder = object : MessageInterceptor {
                override fun onSend(to: Endpoint, message: CoapMessage): CoapMessage? {
                    if (message.isRequest && isHeldBack(message)) {
                        heldBack += message
                        return null
                    }
                    wire += message
                    return message
                }

                override fun onReceive(from: Endpoint, message: CoapMessage): CoapMessage = message.also { wire += it }
            }
            val config = CoapEndpointConfig {
                timeSource = endpointConfig.timeSource
                random = Random(2)
                interceptors = listOf(recorder)
            }
            val endpoint = CoapEndpoint(scope, config, clientSide.transport, clientSide.connectors, clientSide.listeners)
            val resolver = EndpointResolver { uri -> clientSide.peer(EndpointResolver.Default.resolve(uri)) }
            return CoapClient(
                endpoint,
                CoapClientConfig {
                    this.security = security
                    this.resolver = resolver
                    this.echoRetry = echoRetry
                    // These tests look at what the server sends by itself; RenewedOscoreObservationTest has the rest.
                    renewObservations = false
                },
            )
        }
    }

    private suspend fun TestScope.setup(restarted: Boolean = false): Setup =
        setup(if (restarted) restoredContext(serverParameters, crypto) else ephemeralContext(serverParameters, crypto))

    private suspend fun TestScope.setup(
        serverContext: SecurityContext,
        repository: MutableSecurityContextRepository = InMemoryContextRepository(),
        isPermitted: () -> Boolean = { true },
        deduplicationEntries: Int? = null,
        decorate: (ServerMessageSecurity) -> ServerMessageSecurity = { it },
    ): Setup {
        val link = link(InMemoryNetwork(backgroundScope, Random(1)), InMemoryConnections(chunkSize = 7))
        repository.add(serverContext)
        val events = mutableListOf<EndpointEvent>()
        val config = CoapEndpointConfig {
            timeSource = testScheduler.timeSource
            random = Random(1)
            deduplicationEntries?.let { maxDeduplicationEntries = it }
            eventListener = EndpointEventListener { events += it }
        }
        val side = link.server()
        val counter = Counter()
        val seen = mutableListOf<SecurityIdentity?>()
        val stored = mutableListOf<ByteArray>()
        val door = Door()
        val endpoint = CoapEndpoint(backgroundScope, config, side.transport, side.connectors, side.listeners)
        val server = CoapServer(endpoint, CoapServerConfig(security = decorate(OscoreServer(repository)))) {
            access = AccessPolicy { AccessPolicy.MessageSecurityRequired.permits(it) && isPermitted() }
            add(counter)
            resource("lights") {
                get {
                    seen += securityIdentity
                    CoapResponse.content("on")
                }
            }
            resource("door") {
                freshness = RequestFreshness(within = 30.seconds)
                post {
                    door.opened++
                    CoapResponse.changed()
                }
            }
            resource("hatch") {
                post {
                    door.hatchOpened++
                    CoapResponse.changed()
                }
            }
            resource("big") {
                get { CoapResponse.content(body(BIG), ContentFormat.OCTET_STREAM) }
                put {
                    stored += payload
                    CoapResponse.changed()
                }
            }
            resource("firmware") {
                get { CoapResponse.content(body(BIG).asBodySource(), etag = byteArrayOf(1)) }
                putStreamed(maxSize = 1_000_000) { body ->
                    stored += body.toList().reduce(ByteArray::plus)
                    CoapResponse.changed()
                }
            }
        }
        return Setup(link, server, side, config, counter, repository, events, seen, stored, door)
    }

    private suspend fun TestScope.protectedClient(setup: Setup): CoapClient =
        setup.client(backgroundScope, OscoreClient(ephemeralContext(clientParameters, crypto)))

    private fun body(size: Int): ByteArray = ByteArray(size) { (it * 7 + it / 253).toByte() }

    @Test
    fun rfc8613Section8AProtectedRequestReachesItsResourceWithTheContextsIdentity() = runTest {
        val setup = setup()
        val client = protectedClient(setup)

        assertEquals("on", client.get(setup.uri("/lights")).payloadAsText())

        assertEquals(OscoreIdentity(byteArrayOf(0x0a), null), setup.seen.single())
        val messages = setup.wire.filter { it.isRequest || it.isResponse }
        assertTrue(messages.isNotEmpty() && messages.all { it.options.oscore != null }, "every request and response is protected")
        assertTrue(messages.none { it.options.uriPath.isNotEmpty() }, "Uri-Path is inner (Class E)")
    }

    /**
     * RFC 7252 §4.5, RFC 8613 §7.4: protected requests are not idempotent for deduplication, so three quarters of
     * the entries hold them. A server whose clients all use OSCORE goes on answering at a rate that would fill the
     * cache many times in EXCHANGE_LIFETIME.
     */
    @Test
    fun aServerWithAFullDeduplicationCacheKeepsAnsweringProtectedRequests() = runTest {
        val setup = setup(ephemeralContext(serverParameters, crypto), deduplicationEntries = 4)
        val client = protectedClient(setup)

        repeat(12) {
            assertEquals(CoapCode.CHANGED, client.post(setup.uri("/hatch")).code, "request $it")
            delay(20.seconds)
        }

        assertEquals(12, setup.door.hatchOpened)
        assertEquals(emptyList(), setup.events.filterIsInstance<EndpointEvent.LimitReached>())
    }

    /** RFC 8613 §4.1.3.4.1: inner Block-wise, so OSCORE protects each block, both ways and on every link. */
    @Test
    fun rfc8613Section4_1_3_4InnerBlockwiseCarriesBodiesBothWays() = runTest {
        val setup = setup()
        val client = protectedClient(setup)

        assertContentEquals(body(BIG), client.get(setup.uri("/big")).payload)
        assertEquals(CoapCode.CHANGED, client.put(setup.uri("/big"), body(BIG)).code)

        assertContentEquals(body(BIG), setup.stored.single())
        val messages = setup.wire.filter { it.isRequest || it.isResponse }
        assertTrue(messages.size > 4, "in blocks: ${messages.size} messages")
        val outer = messages.filter { it.options.block1 != null || it.options.block2 != null }
        assertEquals(emptyList(), outer, "no outer Block options")
    }

    /** Each block is protected by itself, so bodies go in pieces as they do without OSCORE (ADR 0032). */
    @Test
    fun bodiesGoInPiecesInsideOscore() = runTest {
        for (isRestarted in listOf(false, true)) {
            val setup = setup(isRestarted)
            val client = protectedClient(setup)

            assertEquals(CoapCode.CHANGED, client.put(setup.uri("/firmware"), body(BIG).asBodySource()).code)
            val pieces = client.download(setup.uri("/firmware")) { it.body.toList() }

            assertContentEquals(body(BIG), setup.stored.single())
            assertTrue(pieces.size > 1, "in ${pieces.size} pieces")
            assertContentEquals(body(BIG), pieces.reduce(ByteArray::plus))
            val messages = setup.wire.filter { it.isRequest || it.isResponse }
            val outer = messages.filter { it.options.block1 != null || it.options.block2 != null }
            assertEquals(emptyList(), outer, "no outer Block options")
        }
    }

    /**
     * A download goes on in the context it began in when the client gets another one meanwhile, as every call does, and
     * fails without one the server knows.
     */
    @Test
    fun aDownloadKeepsItsContext() = runTest {
        val setup = setup()
        val (clientId, serverId) = byteArrayOf(0x0c) to byteArrayOf(0x0d)
        setup.repository.add(ephemeralContext(SecurityContextParameters(secret, serverId, clientId), crypto))
        var context = ephemeralContext(clientParameters, crypto)
        val client = setup.client(backgroundScope, OscoreClient(ClientContextResolver { _, _ -> context }))

        val body = client.download(setup.uri("/firmware")) { response ->
            val first = response.body.first()
            context = ephemeralContext(SecurityContextParameters(secret, clientId, serverId), crypto)
            first + response.body.toList().reduce(ByteArray::plus)
        }

        assertContentEquals(body(BIG), body)
        val options = setup.wire.filter { it.isRequest }.mapNotNull { it.options.oscore }
        val kids = options.mapNotNull { OscoreOptionValue.decode(it).kid?.toList() }
        assertEquals(setOf(listOf<Byte>(0x0a)), kids.toSet())
    }

    /** RFC 8613 §8.3: notifications are protected with the registration's context, and arrive in order. */
    @Test
    fun rfc8613Section8_3ProtectedNotificationsFollowTheState() = runTest {
        val setup = setup()
        val client = protectedClient(setup)
        val values = async { client.observe(setup.uri("/counter")).take(3).toList().map { it.payloadAsText() } }
        delay(1.seconds)
        assertEquals(1, setup.counter.observerCount)

        setup.counter.change()
        delay(1.seconds)
        setup.counter.change()

        assertEquals(listOf("0", "1", "2"), values.await())
        delay(1.seconds)
        assertEquals(0, setup.counter.observerCount, "deregistered")
    }

    /**
     * RFC 8613 §8.3, RFC 7641 §3.6: an observation belongs to the context of its registration. Once the client uses
     * another one, a new collector gets an observation of its own, and the old one still ends when it is cancelled.
     */
    @Test
    fun rfc8613Section8_3ObservationsKeepTheirContextWhenTheClientChangesIt() = runTest {
        val setup = setup()
        val (clientId, serverId) = byteArrayOf(0x0c) to byteArrayOf(0x0d)
        setup.repository.add(ephemeralContext(SecurityContextParameters(secret, serverId, clientId), crypto))
        var context = ephemeralContext(clientParameters, crypto)
        val client = setup.client(backgroundScope, OscoreClient(ClientContextResolver { _, _ -> context }))
        val old = mutableListOf<String>()
        val new = mutableListOf<String>()
        fun collect(values: MutableList<String>) =
            backgroundScope.launch { client.observe(setup.uri("/counter")).collect { values += it.payloadAsText() } }

        val first = collect(old)
        delay(1.seconds)
        context = ephemeralContext(SecurityContextParameters(secret, clientId, serverId), crypto)
        collect(new)
        delay(1.seconds)
        assertEquals(2, setup.counter.observerCount)
        first.cancel()
        delay(1.seconds)

        assertEquals(1, setup.counter.observerCount)
        assertEquals(listOf(ObserverRemoved.Reason.DEREGISTERED), setup.removals)
        setup.counter.change()
        delay(1.seconds)
        assertEquals(listOf("0"), old)
        assertEquals(listOf("0", "1"), new)
    }

    /**
     * RFC 8613 Appendix B.1.2: a server whose context was restored from a persisted sequence number asks for a
     * freshness proof, a 4.01 with Echo, and the client repeats its request once with that value.
     */
    @Test
    fun rfc8613AppendixB1_2ARestartedServerChallengesOnceWithEcho() = runTest {
        val setup = setup(restarted = true)
        val client = protectedClient(setup)

        assertEquals("on", client.get(setup.uri("/lights")).payloadAsText())

        val requests = setup.wire.filter { it.isRequest }
        assertEquals(2, requests.size, "the request and its repeat")
        assertEquals(1, setup.seen.size, "the resource ran once")
    }

    /** The same behind a decorator, such as an audit log: one that delegates passes the challenge on. */
    @Test
    fun rfc8613AppendixB1_2ADecoratedServerStillChallenges() = runTest {
        val answered = mutableListOf<CoapCode>()
        val setup = setup(restoredContext(serverParameters, crypto), decorate = { inner ->
            object : ServerMessageSecurity {
                override suspend fun unprotectRequest(request: CoapMessage, peer: Endpoint): UnprotectedRequest? {
                    val verified = inner.unprotectRequest(request, peer) ?: return null
                    return object : UnprotectedRequest by verified {
                        override suspend fun protectResponse(response: CoapMessage): CoapMessage {
                            answered += response.code
                            return verified.protectResponse(response)
                        }
                    }
                }
            }
        })
        val client = protectedClient(setup)

        assertEquals("on", client.get(setup.uri("/lights")).payloadAsText())

        assertEquals(listOf(CoapCode.UNAUTHORIZED, CoapCode.CONTENT), answered)
        assertEquals(1, setup.seen.size, "the resource ran once")
    }

    /**
     * RFC 8613 §7.2.1: a server that used its last Sender Sequence Number, here on a notification, sends nothing
     * protected any more, and answers requests like a server without the context, so that the client gets a new one.
     */
    @Test
    fun rfc8613Section7_2_1AServerWithoutSequenceNumbersStopsAnswering() = runTest {
        val store = EphemeralSequenceNumberStore().apply { store(serverParameters.name, SecurityContext.MAX_SEQUENCE_NUMBER) }
        val setup = setup(SecurityContext.derive(serverParameters, crypto, store, freshness = FreshnessPolicy.ASSUME_FRESH))
        val client = protectedClient(setup)
        val values = mutableListOf<String>()
        val observation = backgroundScope.async { runCatching { client.observe(setup.uri("/counter")).collect { values += it.payloadAsText() } } }
        delay(1.seconds)
        setup.counter.change()
        delay(1.seconds)
        assertEquals(listOf("0", "1"), values, "the last number still protects a notification")

        setup.wire.clear()
        val failure = assertIs<CoapException>(runCatching { client.get(setup.uri("/lights")) }.exceptionOrNull())
        setup.counter.change()
        delay(1.seconds)

        assertEquals(CoapException.Reason.UNVERIFIED_RESPONSE, failure.reason)
        assertEquals(CoapCode.UNAUTHORIZED, assertNotNull(failure.response).code)
        assertTrue(setup.seen.isEmpty(), "the resource did not run")
        assertEquals(listOf("0", "1"), values)
        assertTrue(setup.wire.none { it.isResponse && it.options.oscore != null }, "nothing is protected any more")
        observation.cancel()
    }

    /**
     * Observes the counter with [client] until its flow ends: the values that arrived. The first notification has
     * arrived when this returns, so a test that expects silence afterwards has seen that there was something to hear.
     */
    private suspend fun TestScope.observing(setup: Setup, client: CoapClient): List<String> {
        val values = mutableListOf<String>()
        val before = setup.counter.value
        backgroundScope.launch { client.observe(setup.uri("/counter")).collect { values += it.payloadAsText() } }
        delay(1.seconds)
        setup.counter.change()
        delay(1.seconds)
        assertEquals(listOf("$before", "${before + 1}"), values, "observing")
        assertEquals(1, setup.counter.observerCount)
        setup.wire.clear()
        return values
    }

    /**
     * An application revokes a client by removing its context. Its observation ends then: nothing more goes to it,
     * not even an error, since that would need the withdrawn context (RFC 8613 §8.3: errors are protected too).
     */
    @Test
    fun aRemovedContextEndsItsObservationSilently() = runTest {
        val setup = setup()
        val client = protectedClient(setup)
        val values = observing(setup, client)
        val context = assertNotNull(setup.repository.find(byteArrayOf(0x0a), null))

        assertTrue(setup.repository.remove(context))
        val sequence = context.peekSequenceNumber()
        repeat(3) {
            setup.counter.change()
            delay(1.minutes)
        }

        assertEquals(emptyList(), setup.newResponses(), "nothing on the wire")
        assertEquals(sequence, context.peekSequenceNumber(), "nothing was protected with the removed context")
        assertEquals(2, values.size)
        assertEquals(0, setup.counter.observerCount)
        assertEquals(listOf(ObserverRemoved.Reason.SECURITY_CONTEXT_GONE), setup.removals)
        // The client learns it at its next request (RFC 8613 §8.2 step 2).
        val failure = assertIs<CoapException>(runCatching { client.get(setup.uri("/lights")) }.exceptionOrNull())
        assertEquals(CoapCode.UNAUTHORIZED, assertNotNull(failure.response).code)
    }

    /**
     * The context that replaces another has the same identifiers and other keys: the observation belongs to the old
     * one.
     */
    @Test
    fun aReplacedContextEndsItsObservationSilently() = runTest {
        val setup = setup()
        observing(setup, protectedClient(setup))

        setup.repository.add(ephemeralContext(serverParameters, crypto))
        setup.counter.change()
        delay(1.minutes)

        assertEquals(emptyList(), setup.newResponses())
        assertEquals(listOf(ObserverRemoved.Reason.SECURITY_CONTEXT_GONE), setup.removals)
    }

    /**
     * A decorator may answer [UnprotectedRequest.isCurrent] itself instead of asking the layer it wraps. [OscoreServer]
     * then refuses to protect a notification under a removed context, so nothing goes out.
     */
    @Test
    fun aDecoratorThatDoesNotPassTheQuestionOnStillSendsNothing() = runTest {
        val setup = setup(ephemeralContext(serverParameters, crypto), decorate = { inner ->
            object : ServerMessageSecurity {
                override suspend fun unprotectRequest(request: CoapMessage, peer: Endpoint): UnprotectedRequest? {
                    val verified = inner.unprotectRequest(request, peer) ?: return null
                    return object : UnprotectedRequest by verified {
                        override suspend fun isCurrent(): Boolean = true
                    }
                }
            }
        })
        observing(setup, protectedClient(setup))

        setup.repository.remove(assertNotNull(setup.repository.find(byteArrayOf(0x0a), null)))
        setup.counter.change()
        delay(1.minutes)

        assertEquals(emptyList(), setup.newResponses())
        assertEquals(listOf(ObserverRemoved.Reason.FAILED), setup.removals)
    }

    /** RFC 7641 §4.2, ADR 0008: a client whose right is withdrawn, and whose context is not, is told so, protected. */
    @Test
    fun aRevokedObserverGetsAProtected4_03() = runTest {
        var isPermitted = true
        val setup = setup(ephemeralContext(serverParameters, crypto), isPermitted = { isPermitted })
        val client = protectedClient(setup)
        val received = async { client.observe(setup.uri("/counter")).toList() }
        delay(1.seconds)
        setup.counter.change()
        delay(1.seconds)

        isPermitted = false
        setup.counter.change()

        assertEquals(listOf(CoapCode.CONTENT, CoapCode.CONTENT, CoapCode.FORBIDDEN), received.await().map { it.code })
        assertNotNull(setup.newResponses().last().options.oscore, "protected")
        assertEquals(listOf(ObserverRemoved.Reason.ACCESS_REVOKED), setup.removals)
        assertEquals(CoapCode.FORBIDDEN, client.get(setup.uri("/lights")).code, "as a request gets now")
    }

    /**
     * The context of an observation that is silent, since nothing changes, is not evicted for a newcomer. Once the
     * client stopped observing, it is like any other.
     */
    @Test
    fun aBoundedRepositoryKeepsTheContextOfAnObservation() = runTest {
        val contexts = InMemoryContextRepository(maxEstablishedContexts = 1)
        val established = object : MutableSecurityContextRepository by contexts {
            override suspend fun add(context: SecurityContext) = assertTrue(contexts.addIfAbsent(context))
        }
        val context = ephemeralContext(serverParameters, crypto)
        val setup = setup(context, established)
        val client = protectedClient(setup)
        val values = mutableListOf<String>()
        val observing = backgroundScope.launch { client.observe(setup.uri("/counter")).collect { values += it.payloadAsText() } }
        delay(1.seconds)
        suspend fun newcomer(id: Byte) =
            ephemeralContext(SecurityContextParameters(secret, senderId = byteArrayOf(0x0b), recipientId = byteArrayOf(id)), crypto)

        repeat(3) { assertFalse(contexts.addIfAbsent(newcomer(0x20)), "no room") }
        setup.counter.change()
        delay(1.seconds)
        assertEquals(listOf("0", "1"), values, "the observation goes on")

        observing.cancel()
        delay(1.seconds)
        assertEquals(0, setup.counter.observerCount)
        assertFalse(context.isObserved)
        assertTrue(contexts.addIfAbsent(newcomer(0x21)))
        assertNull(contexts.find(context.recipientId, null))
    }

    /** An application that limits how long a context lasts limits its observations with it, however they are used. */
    @Test
    fun anExpiredContextEndsItsObservation() = runTest {
        val contexts = InMemoryContextRepository(establishedLifetime = 1.hours, timeSource = testScheduler.timeSource)
        val established = object : MutableSecurityContextRepository by contexts {
            override suspend fun add(context: SecurityContext) = assertTrue(contexts.addIfAbsent(context))
        }
        val setup = setup(ephemeralContext(serverParameters, crypto), established)
        val values = observing(setup, protectedClient(setup))
        delay(30.minutes)
        setup.counter.change()
        delay(1.minutes)
        assertEquals(listOf("0", "1", "2"), values)
        setup.wire.clear()

        delay(30.minutes)
        setup.counter.change()
        delay(1.minutes)

        assertEquals(emptyList(), setup.newResponses())
        assertEquals(listOf(ObserverRemoved.Reason.SECURITY_CONTEXT_GONE), setup.removals)
    }

    /**
     * A repository answers what requests ask it: a context is still current when either the pair its requests carry or
     * its own pair finds it. One written for clients that send no 'kid context' knows no ID Context at all, and a
     * repository that finds by Recipient ID as long as only one context has it stops doing so once a second comes.
     */
    @Test
    fun rfc8613Section3_3AContextIsCurrentUnderEitherPairThatNamesIt() = runTest {
        val idContext = byteArrayOf(0x37, 0x01)
        fun SecurityContextParameters.withIdContext() =
            SecurityContextParameters(secret, senderId, recipientId, idContext = idContext, includeIdContext = false)
        val byRecipientIdOnly = object : MutableSecurityContextRepository by InMemoryContextRepository() {
            private var only: SecurityContext? = null
            override suspend fun add(context: SecurityContext) {
                only = context
            }

            override suspend fun find(recipientId: ByteArray, idContext: ByteArray?): SecurityContext? =
                only.takeIf { idContext == null }
        }
        for (repository in listOf(byRecipientIdOnly, InMemoryContextRepository())) {
            val setup = setup(ephemeralContext(serverParameters.withIdContext(), crypto), repository)
            val clientContext = ephemeralContext(clientParameters.withIdContext(), crypto)
            val values = observing(setup, setup.client(backgroundScope, OscoreClient(clientContext)))
            if (repository is InMemoryContextRepository) {
                val second = with(serverParameters) {
                    SecurityContextParameters(secret, senderId, recipientId, idContext = byteArrayOf(0x38))
                }
                repository.add(ephemeralContext(second, crypto))
                assertNull(repository.find(serverParameters.recipientId, null), "the request's own pair names two contexts now")
            }

            setup.counter.change()
            delay(1.minutes)

            assertEquals(listOf("0", "1", "2"), values)
            assertEquals(1, setup.counter.observerCount)
        }
    }

    /** A client that puts [option] inside a request it protects, where it does not belong: [OscoreClient] never does. */
    private class PutsInside(private val context: SecurityContext, private val option: CoapOption) : ClientMessageSecurity {
        override suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean) = true

        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest {
            val kid = context.senderId
            val piv = OscoreProtection.encodePartialIv(context.takeSequenceNumber())
            val nonce = context.nonce(kid, piv)
            val options = OptionSet.Builder().apply { request.options.filter { it.number == CoapOptions.URI_PATH.number }.forEach(::add) }.add(option)
            val plaintext = ByteArrayBuilder(64).append(request.code.value).also { OptionCodec.write(options.build(), ByteArray(0), it) }.toByteArray()
            val ciphertext = context.senderAead.encrypt(nonce, plaintext, OscoreProtection.additionalData(context, kid, piv))
            val binding = RequestBinding(context, kid, piv, nonce, isObserveRegistration = false, allowsSeveralResponses = false)
            return object : ProtectedRequest {
                override val message = request.toBuilder().apply {
                    code = CoapCode.POST
                    replaceOptions(OptionSet.Builder().oscore(OscoreOptionValue(piv, kid).encode()).build())
                    payload = ciphertext
                }.build()

                override suspend fun unprotectResponse(response: CoapMessage): ResponseVerification =
                    ResponseVerification.Verified(OscoreProtection.unprotectResponse(binding, response).first)

                override suspend fun protectInSameContext(request: CoapMessage, maxMessageSize: Int) = null

                override suspend fun onExchangeEnded() {}
            }
        }
    }

    /**
     * RFC 8613 §4.1.3.7 and RFC 9668 §3.1: OSCORE and EDHOC are Class U, so inside a protected request they are
     * critical options the server does not know there (RFC 7252 §5.4.1). It answers 4.02, protected, and runs nothing.
     */
    @Test
    fun rfc8613Section4_1_3_7AnOscoreOrEdhocOptionInsideIsABadOption() = runTest {
        for (option in listOf(CoapOption(CoapOptions.OSCORE.number, OscoreOptionValue(byteArrayOf(0), byteArrayOf(0x0a)).encode()), CoapOption.empty(CoapOptions.EDHOC.number))) {
            val setup = setup()
            val client = setup.client(backgroundScope, PutsInside(ephemeralContext(clientParameters, crypto), option))

            val response = client.get(setup.uri("/lights"))

            assertEquals(CoapCode.BAD_OPTION, response.code, "option ${option.number}")
            assertTrue(setup.seen.isEmpty(), "option ${option.number}: the resource did not run")
        }
    }

    /**
     * RFC 9175 §2.3: a resource that asks for fresh requests costs the client one round trip more, which its caller does
     * not notice. The Echo value travels inside OSCORE only (§2.2.1).
     */
    @Test
    fun rfc9175Section2_3AFreshResourceOverOscore() = runTest {
        val setup = setup()
        val client = protectedClient(setup)

        assertEquals(CoapCode.CHANGED, client.post(setup.uri("/door")).code)

        assertEquals(1, setup.door.opened)
        assertEquals(2, setup.wire.count { it.isRequest }, "the request and its repeat")
        assertTrue(setup.wire.none { it.options.echo != null }, "an Inner option in both directions")
    }

    /** Runs [request], which fails since someone on the path stops what it sends after the first [before] messages; what that was. */
    private suspend fun Setup.holdBack(before: Int, request: suspend () -> Unit): CoapMessage {
        var sent = 0
        heldBack.clear()
        isHeldBack = { sent++ >= before }
        val failure = assertIs<CoapException>(runCatching { request() }.exceptionOrNull())
        assertTrue(failure.reason in setOf(CoapException.Reason.RESPONSE_TIMEOUT, CoapException.Reason.TRANSMISSION_TIMEOUT), "$failure")
        isHeldBack = { false }
        return heldBack.first()
    }

    /** Sends [held] from this client's address, with [more] options outside the protection. */
    private suspend fun CoapClient.deliver(setup: Setup, held: CoapMessage, more: OptionSet.Builder.() -> Unit = {}) {
        val delivered = CoapRequest.Builder(held.code, CoapUri.parse(setup.uri("")))
            .apply { payload = held.payload }
            .options {
                held.options.forEach { add(it) }
                more()
            }
            .build()
        // The answer is protected, so the request verified, and this client can make nothing of it.
        assertEquals(CoapException.Reason.BAD_RESPONSE, assertIs<CoapException>(runCatching { request(delivered) }.exceptionOrNull()).reason)
        assertNotNull(setup.wire.last { it.isResponse }.options.oscore)
    }

    /**
     * The attack that freshness is for (RFC 9175 §2.4 item 1): someone on the path can neither read nor change "open the
     * door", but holds it back, so that the client gives up, and delivers it when nobody expects it any more. OSCORE takes
     * it, since its replay window never saw the message.
     */
    @Test
    fun rfc9175Section2_4AProtectedRequestHeldBackHasNoEffectWhenItComesLate() = runTest {
        val setup = setup()
        val client = protectedClient(setup)
        val attacker = setup.client(backgroundScope, security = null)
        suspend fun deliverAnHourLater(path: String, before: Int) {
            val held = setup.holdBack(before) { client.post(setup.uri(path)) }
            delay(1.hours)
            attacker.deliver(setup, held)
        }

        deliverAnHourLater("/hatch", before = 0)
        assertEquals(1, setup.door.hatchOpened, "without freshness the attack works")

        deliverAnHourLater("/door", before = 0) // the request without an Echo value
        deliverAnHourLater("/door", before = 1) // its repeat, with the value of an hour ago
        assertEquals(0, setup.door.opened)

        assertEquals(CoapCode.CHANGED, client.post(setup.uri("/door")).code, "the client's own next request works")
        assertEquals(1, setup.door.opened)
    }

    /** RFC 8613 §4.1.3.5 and RFC 9175 §2.2.1: whatever stands outside the protection is no Echo of the client's. */
    @Test
    fun rfc9175Section2_2_1AnOuterEchoProvesNothing() = runTest {
        val setup = setup()
        val client = setup.client(backgroundScope, OscoreClient(ephemeralContext(clientParameters, crypto)), echoRetry = false)
        val attacker = setup.client(backgroundScope, security = null)
        val held = setup.holdBack(before = 0) { client.post(setup.uri("/door")) }
        val good = assertNotNull(client.post(setup.uri("/door")).options.echo)

        attacker.deliver(setup, held) { echo(good) }

        assertEquals(0, setup.door.opened)
        assertEquals(CoapCode.CHANGED, client.post(setup.uri("/door")) { options { echo(good) } }.code)
        assertEquals(1, setup.door.opened, "inside the protection it does")
    }

    /** RFC 8613 Appendix B.1.2 and RFC 9175 §2.3: the server asks once for its replay window and once for the resource. */
    @Test
    fun rfc8613AppendixB1_2ARestartedServerThenAFreshResource() = runTest {
        val setup = setup(restarted = true)
        val client = protectedClient(setup)

        assertEquals(CoapCode.CHANGED, client.post(setup.uri("/door")).code)

        assertEquals(1, setup.door.opened)
        assertEquals(3, setup.wire.count { it.isRequest }, "the request and two repeats")
    }

    /** ADR 0008: a server with OSCORE refuses an unprotected request by default, before the resource runs. */
    @Test
    fun adr0008AnUnprotectedRequestIsRefused() = runTest {
        val setup = setup()
        val plain = setup.client(backgroundScope, security = null)

        assertEquals(CoapCode.UNAUTHORIZED, plain.get(setup.uri("/lights")).code)
        assertTrue(setup.seen.isEmpty())
    }

    /**
     * RFC 8613 §8.2 and ADR 0008: a context the server does not know gets an unprotected 4.01, which the client
     * cannot verify, so the request fails with [CoapException.Reason.UNVERIFIED_RESPONSE] and is not repeated.
     */
    @Test
    fun rfc8613Section8_2AnUnprotectedErrorFailsTheRequest() = runTest {
        val setup = setup()
        val stranger = SecurityContextParameters(secret, senderId = byteArrayOf(0x0c), recipientId = byteArrayOf(0x0b))
        val client = setup.client(backgroundScope, OscoreClient(ephemeralContext(stranger, crypto)))

        val failure = assertIs<CoapException>(runCatching { client.get(setup.uri("/lights")) }.exceptionOrNull())

        assertEquals(CoapException.Reason.UNVERIFIED_RESPONSE, failure.reason)
        assertEquals(CoapCode.UNAUTHORIZED, assertNotNull(failure.response).code)
        assertNull(failure.response?.options?.oscore)
        assertEquals(1, setup.wire.count { it.isRequest }, "not repeated")
        assertTrue(setup.seen.isEmpty())
    }

    /**
     * RFC 8613 §4.1.3.2: the address is not protected, so somebody on the path can bring a request for one server to
     * another. It is not processed there, since the other one has a context of its own, here with the same IDs.
     */
    @Test
    fun rfc8613Section4_1_3_2ARequestForAnotherServerIsNotProcessed() = runTest {
        val secret = "another server's secret".encodeToByteArray()
        val other = SecurityContextParameters(secret, senderId = byteArrayOf(0x0b), recipientId = byteArrayOf(0x0a))
        val setup = setup(ephemeralContext(other, crypto))
        val client = protectedClient(setup)

        val failure = assertIs<CoapException>(runCatching { client.post(setup.uri("/hatch")) }.exceptionOrNull())

        assertEquals(CoapException.Reason.UNVERIFIED_RESPONSE, failure.reason)
        assertEquals(CoapCode.BAD_REQUEST, assertNotNull(failure.response).code, "Decryption failed")
        assertEquals(0, setup.door.hatchOpened)
    }

    /**
     * RFC 8613 §4.3 lets an endpoint protect signaling messages, which kcoap does not. A peer's protected Ping has the
     * outer code POST, so it is a request like any other here: it verifies, names no method, and nothing runs.
     */
    @Test
    fun rfc8613Section4_3AProtectedPingIsAnsweredAsARequest() = runTest {
        val setup = setup()
        val oscore = OscoreClient(ephemeralContext(clientParameters, crypto))
        val client = setup.client(
            backgroundScope,
            object : ClientMessageSecurity by oscore {
                override suspend fun protectRequest(
                    request: CoapMessage,
                    peer: Endpoint,
                    maxMessageSize: Int,
                ): ProtectedRequest? {
                    val isPing = request.options.uriPath.isEmpty()
                    val sent = if (isPing) request.toBuilder().apply { code = CoapCode.PING }.build() else request
                    return oscore.protectRequest(sent, peer, maxMessageSize)
                }
            },
        )

        assertEquals(CoapCode.NOT_FOUND, client.get(setup.uri("/")).code)
        assertEquals("on", client.get(setup.uri("/lights")).payloadAsText(), "the server goes on")
    }

    private companion object {
        /** Larger than one message on either link, so it goes in blocks: datagrams of 1152, BERT blocks of 8 KiB. */
        const val BIG = 20_000
    }
}
