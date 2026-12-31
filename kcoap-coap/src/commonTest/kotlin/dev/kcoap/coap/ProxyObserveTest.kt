package dev.kcoap.coap

import dev.kcoap.coap.ProxyFixture.Companion.INSIDE
import dev.kcoap.coap.ProxyFixture.Companion.ORIGIN
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.ObserveCancellation
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ForwardProxy
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.ProxyPolicy
import dev.kcoap.coap.server.ProxyRequest
import dev.kcoap.coap.server.ProxyTargets
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.ObserverRemoved
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest

/** Observe through a proxy (RFC 7641 §5): it registers with the server for itself, and serves its clients from that. */
class ProxyObserveTest {
    private class Counter(name: String = "counter", private val maxAge: Long = 60) : ObservableResource(name) {
        var value = 0
        var code = CoapCode.CONTENT
        override suspend fun handle(context: RequestContext): CoapResponse =
            if (code.isSuccess) {
                CoapResponse.content("$value").withOptions { maxAge(maxAge) }
            } else {
                CoapResponse.error(code, "gone")
            }

        fun change(newValue: Int) {
            value = newValue
            notifyObservers()
        }
    }

    /** What a client gets of an observation, in order, until the test cancels it or it ends. */
    private class Watched(val job: Job, val received: List<CoapResponse>) {
        val texts: List<String> get() = received.map { it.payloadAsText() }
    }

    private fun CoroutineScope.watch(client: CoapClient, uri: String): Watched {
        val received = mutableListOf<CoapResponse>()
        return Watched(launch { client.observe(uri).collect { received += it } }, received)
    }

    private val ProxyFixture.registrations: List<CoapMessage> get() = forwarded.filter { it.options.observe == 0L }
    private val ProxyFixture.deregistrations: List<CoapMessage> get() = forwarded.filter { it.options.observe == 1L }

    @Test
    fun rfc7641Section5NotificationsPassAndTheEndDoesToo() = runTest {
        val setup = proxied()
        val counter = Counter()
        setup.origin { add(counter) }
        val watched = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(1.seconds)
        assertEquals(1, setup.proxy.stats().observers)
        assertEquals(1, setup.proxy.stats().proxiedObservations)
        assertEquals(0, setup.proxy.stats().proxiedExchanges, "an observation needs no place among the requests")
        for (value in 1..3) {
            counter.change(value)
            delay(1.seconds)
        }
        assertEquals(listOf("0", "1", "2", "3"), watched.texts)
        val numbers =
            setup.stack.traffic.filter { it.from == ProxyFixture.PROXY }.mapNotNull { it.message?.options?.observe }
        assertEquals(numbers.sorted().distinct(), numbers, "the proxy's own Observe values increase")

        watched.job.cancel()
        delay(1.seconds)
        assertEquals(1, setup.registrations.size)
        assertEquals(1, setup.deregistrations.size)
        assertEquals(0, counter.observerCount)
        setup.assertIdle()
        val added = setup.stack.events.filterIsInstance<EndpointEvent.ObserverAdded>().map { it.path }
        assertEquals(
            setOf("/counter", "coap://10.20.0.7:5683"), added.toSet(), "the proxy names the server, not the path",
        )
    }

    /** RFC 7641 §5: "an intermediary MUST NOT register more than once for the same resource". */
    @Test
    fun rfc7641Section5TwoClientsHaveOneRegistration() = runTest {
        val setup = proxied()
        val counter = Counter()
        setup.origin { add(counter) }
        val first = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(1.seconds)
        // It changes without telling, so what the second client gets first is what the server says now.
        counter.value = 5
        val second = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(1.seconds)
        assertEquals(listOf("5"), second.texts)
        counter.change(6)
        delay(1.seconds)
        assertEquals(listOf("0", "6"), first.texts)
        assertEquals(listOf("5", "6"), second.texts)
        assertEquals(1, setup.registrations.size)
        assertEquals(1, counter.observerCount)

        first.job.cancel()
        delay(1.seconds)
        assertEquals(1, counter.observerCount, "the other client still wants it")
        counter.change(7)
        delay(1.seconds)
        assertEquals(listOf("5", "6", "7"), second.texts)
        second.job.cancel()
        delay(1.seconds)
        assertEquals(0, counter.observerCount)
        setup.assertIdle()
    }

    /**
     * RFC 7641 §3.3.1: over UDP nobody hears that a server restarted and has no observers any more. A client that
     * wants to be sure registers again now and then, and so does the proxy then, on the token it has, for all of its
     * clients.
     */
    @Test
    fun aClientThatRegistersAgainFindsAServerThatForgot() = runTest {
        val setup = proxied()
        val before = Counter()
        val origin = setup.origin { add(before) }
        val first = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(1.seconds)
        origin.close()
        origin.endpoint.close()
        val counter = Counter().apply { value = 10 }
        setup.origin { add(counter) }
        delay(30.seconds)
        counter.change(11)
        delay(1.seconds)
        assertEquals(listOf("0"), first.texts, "the server does not know the proxy")

        // Not while the state may still be used: it is not past its Max-Age.
        val early = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(1.seconds)
        assertEquals(listOf("11"), early.texts)
        assertEquals(1, setup.registrations.size)
        early.job.cancel()
        delay(3.minutes)

        val second = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(1.seconds)
        assertEquals("11", second.texts.first())
        assertEquals(listOf("0", "11"), first.texts)
        assertEquals(2, setup.registrations.size)
        assertEquals(1, setup.registrations.map { it.tokenHex }.toSet().size)
        assertEquals(1, counter.observerCount)
        counter.change(12)
        delay(1.seconds)
        assertEquals(listOf("0", "11", "12"), first.texts)
        assertEquals("12", second.texts.last())
        listOf(first, second).forEach { it.job.cancel() }
        delay(1.seconds)
        assertEquals(0, counter.observerCount)
        setup.assertIdle()
    }

    @Test
    fun aServerThatIsGoneEndsTheObservationWhenAClientRegistersAgain() = runTest {
        val setup = proxied()
        val origin = setup.origin { add(Counter()) }
        val first = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(1.seconds)
        origin.close()
        origin.endpoint.close()
        delay(2.minutes)
        val second = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(5.minutes)
        assertEquals(listOf(CoapCode.CONTENT, CoapCode.GATEWAY_TIMEOUT), first.received.map { it.code })
        assertEquals(listOf(CoapCode.GATEWAY_TIMEOUT), second.received.map { it.code })
        setup.assertIdle()
    }

    /** What makes another request makes another registration: here the query and Accept. */
    @Test
    fun differentRequestsHaveRegistrationsOfTheirOwn() = runTest {
        val setup = proxied()
        val counter = Counter()
        setup.origin { add(counter) }
        val uri = "coap://10.20.0.7/counter"
        val requests = listOf(uri, "$uri?x", "$uri?y").map { CoapRequest.Builder(CoapCode.GET, CoapUri.parse(it)) } +
            CoapRequest.Builder(CoapCode.GET, CoapUri.parse(uri)).accept(ContentFormat.TEXT_PLAIN)
        val clients = requests.map { setup.client() }
        val jobs = clients.zip(requests).map { (client, request) ->
            launch { client.observe(request.build()).collect { } }
        }
        delay(1.seconds)
        assertEquals(4, setup.registrations.size)
        assertEquals(4, setup.proxy.stats().proxiedObservations)
        jobs.forEach { it.cancel() }
        delay(1.seconds)
        setup.assertIdle()
        assertEquals(0, counter.observerCount)
    }

    /**
     * What a server is told by one client is for the others only if they asked the same, to the last byte: a GET with
     * a body, or a FETCH with If-None-Match, looks like one without to everybody but a server that heeds them.
     */
    @Test
    fun aRequestWithMoreThanItsKeySaysIsNotShared() = runTest {
        val setup = proxied()
        val counter = object : ObservableResource("counter") {
            override suspend fun handle(context: RequestContext): CoapResponse {
                val body = context.payloadAsText()
                if (body == "refused") return CoapResponse.error(CoapCode.BAD_REQUEST)
                return CoapResponse.content("<$body>")
            }
        }
        setup.origin { add(counter) }
        suspend fun ProxyFixture.Raw.register(method: CoapCode, body: String, ifNoneMatch: Boolean = false) =
            send(method) {
                options {
                    proxyUri("coap://10.20.0.7/counter").observe(0)
                    if (ifNoneMatch) ifNoneMatch()
                    if (method == CoapCode.FETCH) contentFormat(ContentFormat.TEXT_PLAIN)
                }
                payload = body.encodeToByteArray()
            }

        // Each pair at the same time: the second one's registration would find the first one's on its way.
        val clients = List(6) { setup.raw() }
        clients[0].register(CoapCode.GET, "refused")
        clients[1].register(CoapCode.GET, "")
        clients[2].register(CoapCode.GET, "a body")
        clients[3].register(CoapCode.FETCH, "q", ifNoneMatch = true)
        clients[4].register(CoapCode.FETCH, "q")
        clients[5].register(CoapCode.GET, "")
        delay(1.seconds)
        counter.notifyObservers()
        delay(1.seconds)
        val received = clients.map { client ->
            setup.stack.traffic.filter { it.to == client.transport.localEndpoint }.mapNotNull { it.message }
                .distinctBy { it.messageId }.map { it.code to it.payload.decodeToString() }
        }
        fun twice(text: String) = List(2) { CoapCode.CONTENT to text }
        assertEquals(listOf(CoapCode.BAD_REQUEST to ""), received[0])
        assertEquals(listOf(twice("<>"), twice("<a body>")), received.subList(1, 3))
        assertEquals(listOf(CoapCode.BAD_OPTION), received[3].map { it.first }, "no If-None-Match for a FETCH there")
        assertEquals(listOf(twice("<q>"), twice("<>")), received.subList(4, 6))
        assertEquals(3, setup.proxy.stats().proxiedObservations)
        assertEquals(4, setup.proxy.stats().observers)
    }

    /**
     * A client that asks again tells the others nothing. The proxy asks the server with a registration of its own
     * now and then ([aClientThatRegistersAgainFindsAServerThatForgot]), but not for each request, and an answer
     * that says what everybody knows is no notification.
     */
    @Test
    fun aRequestCausesNoNotificationsToOthers() = runTest {
        for (maxAge in listOf(0L, 5L)) {
            val setup = proxied()
            val counter = Counter(maxAge = maxAge)
            setup.origin { add(counter) }
            val watched = List(10) { watch(setup.client(), "coap://10.20.0.7/counter").also { delay(6.seconds) } }
            val raw = setup.raw()
            repeat(40) {
                raw.ask {
                    token = byteArrayOf(5)
                    options { proxyUri("coap://10.20.0.7/counter").observe(0) }
                }
                delay(6.seconds)
            }
            assertEquals(List(10) { listOf("0") }, watched.map { it.texts })
            // Five minutes: once a minute at most.
            assertTrue(setup.registrations.size in 2..6, "${setup.registrations.size}")
            counter.change(1)
            delay(1.seconds)
            assertEquals(List(10) { listOf("0", "1") }, watched.map { it.texts })
            watched.forEach { it.job.cancel() }
            setup.proxy.close()
            delay(1.seconds)
        }
    }

    /** A server may send a state again (RFC 7641 §4.5), and that goes on: only the proxy's own question is not one. */
    @Test
    fun whatTheServerSaysAgainGoesOn() = runTest {
        val setup = proxied()
        val counter = Counter()
        setup.origin { add(counter) }
        val watched = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(1.seconds)
        repeat(3) {
            counter.change(0)
            delay(1.seconds)
        }
        assertEquals(List(4) { "0" }, watched.texts)
        watched.job.cancel()
    }

    /** RFC 7641 §3.6 and §4.5: a client that forgets answers with a Reset, and one that is gone does not answer. */
    @Test
    fun aClientMayLeaveWithoutAWord() = runTest {
        for (isGone in listOf(false, true)) {
            val setup = proxied()
            val counter = Counter()
            setup.origin { add(counter) }
            val address = Endpoint.Udp("198.51.100.4", 4000)
            val client = setup.client(address) { observeCancellation = ObserveCancellation.FORGET }
            val watched = watch(client, "coap://10.20.0.7/counter")
            delay(1.seconds)
            if (isGone) setup.stack.network.filter = { it.from != address } else watched.job.cancel()
            delay(1.seconds)
            assertEquals(1, counter.observerCount)
            counter.change(1)
            delay(5.minutes)
            assertEquals(0, counter.observerCount)
            setup.assertIdle()
            val reason = setup.stack.events.filterIsInstance<ObserverRemoved>().first().reason
            assertEquals(if (isGone) ObserverRemoved.Reason.NOT_ACKNOWLEDGED else ObserverRemoved.Reason.RESET, reason)
            watched.job.cancel()
        }
    }

    @Test
    fun aClosedConnectionEndsTheObservationAtTheServer() = runTest {
        val udp = StackFixture(this)
        val counter = Counter()
        CoapServer(CoapEndpoint(udp.network.attach(ORIGIN), backgroundScope, udp.endpointConfig())) { add(counter) }
        val upstream = CoapEndpoint(udp.network.attach(INSIDE), backgroundScope, udp.endpointConfig())
        val web = ReliableFixture(this)
        val address = CoapUri.parse("coap+tcp://127.0.0.1")
        val proxy = ForwardProxy(listOf(address), ProxyTargets { network("10.20.0.0/16") }, upstream)
        val server = web.server(config = CoapServerConfig(proxy = proxy)) {}
        val client = web.client(CoapClientConfig { this.proxy = address })
        val received = mutableListOf<String>()
        val job = launch {
            runCatching { client.observe("coap://10.20.0.7/counter").collect { received += it.payloadAsText() } }
        }
        delay(1.seconds)
        counter.change(1)
        delay(1.seconds)
        assertEquals(listOf("0", "1"), received)
        client.endpoint.close()
        delay(1.seconds)
        assertEquals(0, counter.observerCount)
        assertEquals(0, server.stats().proxiedObservations)
        assertEquals(0, server.stats().observers)
        job.join()
    }

    @Test
    fun closingTheServerEndsItsObservationsAtTheServers() = runTest {
        val setup = proxied()
        val counter = Counter()
        setup.origin { add(counter) }
        val watched = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(1.seconds)
        setup.proxy.close()
        delay(1.seconds)
        assertEquals(0, counter.observerCount)
        setup.assertIdle()
        watched.job.cancel()
    }

    /** RFC 7641 §4.2: an error ends the observation, here with the server's own words. */
    @Test
    fun anErrorOfTheServerEndsTheObservation() = runTest {
        val setup = proxied()
        val counter = Counter()
        setup.origin { add(counter) }
        val watched = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(1.seconds)
        counter.code = CoapCode.NOT_FOUND
        counter.change(1)
        delay(1.seconds)
        assertEquals(listOf("0", "gone"), watched.texts)
        assertTrue(watched.job.isCompleted)
        setup.assertIdle()
    }

    /**
     * RFC 7641 §3.2: a server that will not go on sends a 2.xx without Observe. It is the last thing the client gets.
     */
    @Test
    fun aServerThatStopsWithASuccessEndsTheObservation() = runTest {
        val setup = proxied()
        lateinit var registration: CoapMessage
        val transport = setup.scriptedOrigin {
            if (it.options.observe == 0L) registration = it
            CoapMessage.response(it, CoapCode.CONTENT) {
                options { observe(1) }
                payload = "first".encodeToByteArray()
            }
        }
        val watched = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(1.seconds)
        val last = CoapMessage.response(registration, CoapCode.CONTENT) {
            type = CoapMessageType.CON
            messageId = 4711
            payload = "last".encodeToByteArray()
        }
        transport.send(INSIDE, UdpMessageCodec.encode(last))
        delay(1.seconds)
        assertEquals(listOf("first", "last"), watched.texts)
        assertNull(watched.received.last().options.observe)
        assertTrue(watched.job.isCompleted)
        setup.assertIdle()
    }

    /** RFC 7641 §4.1: a server need not support Observe. The client then has an answer and no observation. */
    @Test
    fun aServerWithoutObserveAnswersOnce() = runTest {
        val setup = proxied()
        setup.origin { resource("plain") { get { CoapResponse.content("once") } } }
        for (path in listOf("plain", "nothing")) {
            val watched = watch(setup.client(), "coap://10.20.0.7/$path")
            delay(1.seconds)
            assertEquals(1, watched.received.size)
            assertNull(watched.received.single().options.observe)
            assertTrue(watched.job.isCompleted)
            setup.assertIdle()
        }
        assertEquals(0, setup.stack.events.count { it is EndpointEvent.ObserverAdded })
    }

    @Test
    fun aServerThatDoesNotAnswerIsATimeout() = runTest {
        val setup = proxied()
        setup.scriptedOrigin { null }
        val watched = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(5.minutes)
        assertEquals(listOf(CoapCode.GATEWAY_TIMEOUT), watched.received.map { it.code })
        setup.assertIdle()
    }

    /**
     * RFC 7641 §5 and RFC 7252 §5.10.5: what goes out later than it came is older, so its Max-Age is less. Here a
     * change waits until the client acknowledged the one before (§4.5.1).
     */
    @Test
    fun rfc7641Section5MaxAgeCountsDown() = runTest {
        val setup = proxied()
        lateinit var registration: CoapMessage
        val transport = setup.scriptedOrigin {
            registration = it
            state(it, 1, "0")
        }
        // A client that comes later than the endpoints started: their clocks need not show the same.
        delay(1.minutes)
        val watched = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(1.seconds)
        setup.stack.network.conditions = LinkConditions(latency = 1.seconds)
        for (value in 1..2) {
            val notification = state(registration, value + 1L, "$value").toBuilder().apply {
                type = CoapMessageType.NON
                messageId = value
            }.build()
            transport.send(INSIDE, UdpMessageCodec.encode(notification))
            delay(1.milliseconds)
        }
        delay(20.seconds)
        val received = watched.received.map { it.payloadAsText() to it.options.maxAge }
        assertEquals(listOf("0" to 100L, "1" to 100L, "2" to 99L), received)
        watched.job.cancel()
    }

    private fun state(registration: CoapMessage, number: Long, text: String): CoapMessage =
        CoapMessage.response(registration, CoapCode.CONTENT) {
            options { observe(number).maxAge(100) }
            payload = text.encodeToByteArray()
        }

    /** The policy is asked before each notification, so a client whose rights end gets a last 5.05. */
    @Test
    fun aTargetThatIsNoLongerPermittedEndsTheObservation() = runTest {
        var isPermitted = true
        val network = ProxyTargets { network("10.20.0.0/16") }
        val setup = proxied(
            object : ProxyPolicy by network {
                override suspend fun permitsTarget(request: ProxyRequest) =
                    isPermitted && network.permitsTarget(request)
            },
        )
        val counter = Counter()
        setup.origin { add(counter) }
        val watched = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(1.seconds)
        isPermitted = false
        counter.change(1)
        delay(1.seconds)
        assertEquals(listOf(CoapCode.CONTENT, CoapCode.PROXYING_NOT_SUPPORTED), watched.received.map { it.code })
        assertEquals(0, counter.observerCount)
        setup.assertIdle()
        assertTrue(
            setup.stack.events.any { it is ObserverRemoved && it.reason == ObserverRemoved.Reason.ACCESS_REVOKED },
        )
    }

    /** One that throws permits nothing, also here, and the client hears that it is over. */
    @Test
    fun aPolicyThatFailsMeanwhileEndsTheObservation() = runTest {
        var fails = false
        val network = ProxyTargets { network("10.20.0.0/16") }
        val setup = proxied(
            object : ProxyPolicy by network {
                override suspend fun permitsAddress(request: ProxyRequest, address: Endpoint.Udp): Boolean {
                    check(!fails) { "broken" }
                    return network.permitsAddress(request, address)
                }
            },
        )
        val counter = Counter()
        setup.origin { add(counter) }
        val watched = watch(setup.client(), "coap://10.20.0.7/counter")
        delay(1.seconds)
        fails = true
        counter.change(1)
        delay(1.seconds)
        assertEquals(listOf(CoapCode.CONTENT, CoapCode.INTERNAL_SERVER_ERROR), watched.received.map { it.code })
        assertTrue(watched.received.last().payloadSize == 0, "nothing of the cause")
        assertEquals(0, counter.observerCount)
        setup.assertIdle()
    }

    /** Nobody would hear what comes of it, so it is a request like any other that wants no response (RFC 7967 §2). */
    @Test
    fun aRegistrationThatWantsNoResponseRegistersNothing() = runTest {
        val setup = proxied()
        val counter = Counter()
        setup.origin { add(counter) }
        setup.raw().send { options { proxyUri("coap://10.20.0.7/counter").observe(0).noResponse(26) } }
        delay(1.seconds)
        val sent = setup.forwarded.single().options
        assertEquals(null to 26, sent.observe to sent.noResponse)
        assertEquals(0, counter.observerCount)
        setup.assertIdle()
    }

    /** Who asks for a later block wants the rest of a state, so that registers nothing at the server. */
    @Test
    fun aRequestForALaterBlockRegistersNothing() = runTest {
        val setup = proxied()
        val big = object : ObservableResource("big") {
            override suspend fun handle(context: RequestContext) = CoapResponse.content("0123456789".repeat(20))
        }
        setup.origin { add(big) }
        val block = setup.raw().ask {
            options { proxyUri("coap://10.20.0.7/big").observe(0).block2(BlockOption(1, false, 2)) }
        }
        assertEquals("0123456789".repeat(20).substring(64, 128), block.payload.decodeToString())
        assertNull(block.options.observe)
        assertEquals(emptyList(), setup.registrations)
        setup.assertIdle()
    }

    /** The server's body comes in blocks, and goes on in blocks: a notification has the first (RFC 7959 §3.4). */
    @Test
    fun largeStatesGoOnInBlocks() = runTest {
        val setup = proxied()
        val counter = object : ObservableResource("big") {
            var value = 0
            override suspend fun handle(context: RequestContext) = CoapResponse.content("$value".repeat(3000))
        }
        setup.origin { add(counter) }
        val watched = watch(setup.client(), "coap://10.20.0.7/big")
        delay(1.seconds)
        for (value in 1..2) {
            counter.value = value
            counter.notifyObservers()
            delay(2.seconds)
        }
        assertEquals(listOf("0", "1", "2").map { it.repeat(3000) }, watched.texts)
        watched.job.cancel()
        delay(1.seconds)
        setup.assertIdle()
    }

    /** More than the proxy holds for an observation: the client gets the answer, and has to ask again. */
    @Test
    fun aStateTooLargeToHoldIsNotObserved() = runTest {
        val setup = proxied()
        val counter = object : ObservableResource("big") {
            var size = 70_000
            override suspend fun handle(context: RequestContext) = CoapResponse.content(ByteArray(size))
        }
        setup.origin { add(counter) }
        val tooLarge = watch(setup.client(), "coap://10.20.0.7/big")
        delay(5.seconds)
        assertEquals(listOf(70_000), tooLarge.received.map { it.payloadSize })
        assertTrue(tooLarge.job.isCompleted)
        delay(1.seconds)
        assertEquals(0, counter.observerCount)
        setup.assertIdle()

        counter.size = 100
        val grows = watch(setup.client(), "coap://10.20.0.7/big")
        delay(1.seconds)
        counter.size = 70_000
        counter.notifyObservers()
        delay(5.seconds)
        assertEquals(listOf(100, 70_000), grows.received.map { it.payloadSize })
        assertTrue(grows.job.isCompleted)
        delay(1.seconds)
        setup.assertIdle()
    }

    /** RFC 8132 §2.4: FETCH can be observed, and its body tells registrations apart. */
    @Test
    fun fetchIsObservedToo() = runTest {
        val setup = proxied()
        val echo = object : ObservableResource("echo") {
            var value = 0
            override suspend fun handle(context: RequestContext) =
                CoapResponse.content("${context.payloadAsText()}$value")
        }
        setup.origin { add(echo) }
        val texts = List(2) { mutableListOf<String>() }
        val jobs = texts.mapIndexed { index, into ->
            val request = CoapRequest.Builder(CoapCode.FETCH, CoapUri.parse("coap://10.20.0.7/echo"))
                .payload("q$index-").contentFormat(ContentFormat.TEXT_PLAIN).build()
            val client = setup.client()
            launch { client.observe(request).collect { into += it.payloadAsText() } }
        }
        delay(1.seconds)
        echo.value = 1
        echo.notifyObservers()
        delay(1.seconds)
        assertEquals(listOf(listOf("q0-0", "q0-1"), listOf("q1-0", "q1-1")), texts)
        assertEquals(2, setup.registrations.size)
        jobs.forEach { it.cancel() }
        delay(1.seconds)
        setup.assertIdle()
    }

    /** At the limit a client gets the answer without Observe, which RFC 7641 §4.1 leaves to every server. */
    @Test
    fun observationsHaveALimitInAllAndPerServer() = runTest {
        for (isPerOrigin in listOf(true, false)) {
            val setup = proxied {
                verifiesClientAddresses = false
                if (isPerOrigin) maxObservationsPerOrigin = 2 else maxObservations = 2
            }
            val counters = List(3) { Counter("c$it") }
            setup.origin { counters.forEach { add(it) } }
            val watched =
                List(3) { index -> watch(setup.client(), "coap://10.20.0.7/c$index").also { delay(1.seconds) } }
            assertEquals(listOf(1, 1, 0), counters.map { it.observerCount })
            assertEquals(listOf("0"), watched.last().texts)
            assertTrue(watched.last().job.isCompleted)
            val limits = setup.stack.events.filterIsInstance<EndpointEvent.LimitReached>().map { it.limit }
            assertEquals(listOf(EndpointEvent.LimitReached.Limit.PROXIED_OBSERVATIONS), limits)
            // One that is shared needs no place.
            val shares = watch(setup.client(), "coap://10.20.0.7/c0")
            delay(1.seconds)
            assertTrue(shares.job.isActive)
            (watched + shares).forEach { it.job.cancel() }
            delay(1.seconds)
            setup.assertIdle()
        }
    }

    /** Clients and servers that are gone without a word would fill the places for ever. */
    @Test
    fun anObservationThatWasSilentForADayGivesWay() = runTest {
        val setup = proxied {
            verifiesClientAddresses = false
            maxObservations = 2
        }
        val counters = List(4) { Counter("c$it") }
        setup.origin { counters.forEach { add(it) } }
        suspend fun watchNext(index: Int) = watch(setup.client(), "coap://10.20.0.7/c$index").also { delay(1.seconds) }
        val first = watchNext(0)
        delay(1.hours)
        val second = watchNext(1)
        delay(22.hours)
        assertTrue(watchNext(2).job.isCompleted, "neither was silent for a day")
        delay(2.hours)
        val third = watchNext(3)
        assertTrue(third.job.isActive)
        assertTrue(second.job.isActive)
        assertEquals(CoapCode.GATEWAY_TIMEOUT, first.received.last().code)
        assertEquals(listOf(0, 1, 0, 1), counters.map { it.observerCount })
        assertEquals(2, setup.proxy.stats().proxiedObservations)
        listOf(second, third).forEach { it.job.cancel() }
        delay(1.seconds)
        setup.assertIdle()
    }

    /** The server's limits for observers count here as for its own resources. */
    @Test
    fun aClientHasNoMoreObservationsThanTheServerPermits() = runTest {
        val setup = proxied(serverConfig = { CoapServerConfig(maxObserversPerPeer = 2, proxy = it) })
        val counters = List(3) { Counter("c$it") }
        setup.origin { counters.forEach { add(it) } }
        val client = setup.client()
        val watched = List(3) { index -> watch(client, "coap://10.20.0.7/c$index").also { delay(1.seconds) } }
        assertEquals(2, setup.proxy.stats().observers)
        assertEquals(listOf(true, true, false), watched.map { it.job.isActive })
        assertEquals(listOf("0"), watched.last().texts)
        assertEquals(2, setup.proxy.stats().proxiedObservations)
        watched.forEach { it.job.cancel() }
        delay(1.seconds)
        setup.assertIdle()
    }

    /** A server that takes OSCORE messages, which nobody on the way can read, and answers each on its own. */
    private suspend fun ProxyFixture.protectingOrigin() = scriptedOrigin { request ->
        CoapMessage.response(request, if (request.isObservation) CoapCode.CONTENT else CoapCode.CHANGED) {
            options {
                oscore(byteArrayOf())
                if (request.isObservation) observe(1)
            }
            payload = "answer to ${request.payload.decodeToString()}".encodeToByteArray()
        }
    }

    private val CoapMessage.isObservation: Boolean get() = options.observe == 0L

    private suspend fun ProxyFixture.Raw.askProtected(observe: Long, text: String): CoapMessage =
        ask(CoapCode.FETCH) {
            token = byteArrayOf(5)
            options { proxyUri("coap://10.20.0.7").observe(observe).oscore(byteArrayOf(9, 1, 1)) }
            payload = text.encodeToByteArray()
        }

    /**
     * RFC 8613 §4.1.3.5.1: a proxy cannot make a deregistration that the server takes, so the one of the client goes
     * on, on the token that the server knows. Its answer is protected too and goes back.
     */
    @Test
    fun rfc8613Section4_1_3_5_1AProtectedDeregistrationReachesTheServer() = runTest {
        val setup = proxied()
        setup.protectingOrigin()
        val raw = setup.raw()
        val registered = raw.askProtected(observe = 0, "first")
        assertEquals("answer to first", registered.payload.decodeToString())
        assertNotNull(registered.options.observe)
        assertEquals(1, setup.proxy.stats().proxiedObservations)

        val end = raw.askProtected(observe = 1, "second")
        assertEquals("answer to second", end.payload.decodeToString())
        assertNull(end.options.observe)
        val (registration, deregistration) = setup.forwarded
        assertEquals(1, deregistration.options.observe)
        assertEquals("second", deregistration.payload.decodeToString())
        assertEquals(registration.tokenHex, deregistration.tokenHex)
        delay(1.seconds)
        setup.assertIdle()
    }

    /**
     * RFC 8613 §4.1.3.1: the Max-Age outside a protected message says nothing of the state in it, so it goes on as
     * the server wrote it, however long the notification waited. For others it counts down
     * ([rfc7641Section5MaxAgeCountsDown]).
     */
    @Test
    fun rfc8613Section4_1_3_1TheOuterMaxAgeStays() = runTest {
        val setup = proxied()
        lateinit var registration: CoapMessage
        fun protectedState(number: Long) = CoapMessage.response(registration, CoapCode.CONTENT) {
            options { oscore(byteArrayOf()).observe(number).maxAge(100) }
            payload = "$number".encodeToByteArray()
        }
        val origin = setup.scriptedOrigin {
            registration = it
            protectedState(1)
        }
        val raw = setup.raw()
        assertEquals(100, raw.askProtected(observe = 0, "first").options.maxAge)
        for (number in 2..3) {
            val notification = protectedState(number.toLong()).toBuilder().apply {
                type = CoapMessageType.NON
                messageId = number
            }.build()
            origin.send(INSIDE, UdpMessageCodec.encode(notification))
            delay(1.milliseconds)
        }
        val first = raw.receive()
        assertEquals("2" to 100L, first.payload.decodeToString() to first.options.maxAge)
        assertEquals(CoapMessageType.CON, first.type)
        delay(1500.milliseconds)
        val ack = CoapMessage.empty(CoapMessageType.ACK, first.messageId)
        raw.transport.send(ProxyFixture.PROXY, UdpMessageCodec.encode(ack))
        val second = raw.receive()
        assertEquals("3" to 100L, second.payload.decodeToString() to second.options.maxAge)
    }

    /**
     * RFC 8613 §10: the proxy "SHALL bypass caching". Somebody who recorded a registration sends it from another
     * address: the server has to see it, and refuse it as a replay, and nothing the client was told goes there.
     */
    @Test
    fun aCopiedRegistrationSharesNothingWithTheOneItCopies() = runTest {
        val setup = proxied()
        var registrations = 0
        setup.scriptedOrigin { request ->
            if (request.isObservation && registrations++ > 0) {
                CoapMessage.response(request, CoapCode.UNAUTHORIZED) { payload = "Replay detected".encodeToByteArray() }
            } else {
                CoapMessage.response(request, CoapCode.CONTENT) {
                    options { oscore(byteArrayOf()).observe(1) }
                    payload = "for the client".encodeToByteArray()
                }
            }
        }
        val client = setup.raw()
        assertEquals("for the client", client.askProtected(observe = 0, "registration").payload.decodeToString())
        val copy = setup.raw().askProtected(observe = 0, "registration")
        assertEquals("Replay detected", copy.payload.decodeToString())
        assertEquals(2, registrations)
        assertEquals(1, setup.proxy.stats().proxiedObservations)
    }

    /** RFC 8613 §4.1.3.5.1: whoever does not protect it ends the observation here and not at the server. */
    @Test
    fun aPlainDeregistrationDoesNotGoToAServerThatWouldRefuseIt() = runTest {
        val setup = proxied()
        setup.protectingOrigin()
        val raw = setup.raw()
        raw.askProtected(observe = 0, "first")
        raw.ask {
            token = byteArrayOf(5)
            options { proxyUri("coap://10.20.0.7").observe(1) }
        }
        delay(1.seconds)
        assertEquals(emptyList(), setup.deregistrations)
        setup.assertIdle()
    }

    /** RFC 7641 §4.1: a registration may be answered without Observe, and this one has a body that takes blocks. */
    @Test
    fun aRegistrationThatDoesNotFitOnTheInnerSideIsAnsweredOnce() = runTest {
        val setup = proxied(upstreamDatagramSize = 300)
        val size = object : ObservableResource("size") {
            override suspend fun handle(context: RequestContext) = CoapResponse.content("${context.payload.size}")
        }
        setup.origin { add(size) }
        val request = CoapRequest.Builder(CoapCode.FETCH, CoapUri.parse("coap://10.20.0.7/size"))
            .payload("x".repeat(600)).contentFormat(ContentFormat.TEXT_PLAIN).build()
        assertEquals(listOf("600"), setup.client().observe(request).toList().map { it.payloadAsText() })
        assertEquals(0, size.observerCount)
        setup.assertIdle()
    }

    @Test
    fun aRegistrationRepeatedOnItsTokenKeepsOneObservation() = runTest {
        val setup = proxied()
        val counter = Counter()
        setup.origin { add(counter) }
        val raw = setup.raw()
        repeat(3) {
            val response = raw.ask {
                token = byteArrayOf(5)
                options { proxyUri("coap://10.20.0.7/counter").observe(0) }
            }
            assertNotNull(response.options.observe)
            delay(1.seconds)
        }
        assertEquals(1, setup.proxy.stats().observers)
        assertEquals(1, setup.proxy.stats().proxiedObservations)
        raw.ask {
            token = byteArrayOf(5)
            options { proxyUri("coap://10.20.0.7/nothing") }
        }
        assertEquals(1, setup.proxy.stats().observers, "another request on the token without Observe ends nothing")
        val end = raw.ask {
            token = byteArrayOf(5)
            options { proxyUri("coap://10.20.0.7/counter").observe(1) }
        }
        assertNull(end.options.observe)
        delay(1.seconds)
        assertEquals(0, counter.observerCount)
        setup.assertIdle()
    }

    /**
     * RFC 7641 §4.4: what a client gets on one token has increasing values, also when it takes that token for another
     * server next. With a counter for each, it would take the new answer for an old one.
     */
    @Test
    fun rfc7641Section4_4ValuesIncreaseAcrossServers() = runTest {
        val setup = proxied()
        val servers = (7..9).map { "10.20.0.$it" }
        for (server in servers) setup.origin(Endpoint.Udp(server, 5683)) { add(Counter()) }
        val raw = setup.raw()
        val values = servers.map { server ->
            val answer = raw.ask {
                token = byteArrayOf(5)
                options { proxyUri("coap://$server/counter").observe(0) }
            }
            delay(1.seconds)
            assertNotNull(answer.options.observe)
        }
        assertEquals(values.distinct().sorted(), values)
        assertEquals(1, setup.proxy.stats().observers)
    }

    @Test
    fun staysCorrectOnALossyNetwork() = runTest {
        val setup = proxied()
        val counter = Counter()
        setup.origin { add(counter) }
        setup.stack.network.conditions =
            LinkConditions(lossRate = 0.1, duplicationRate = 0.1, latency = 20.milliseconds, jitter = 100.milliseconds)
        val watched = List(3) { watch(setup.client(), "coap://10.20.0.7/counter") }
        delay(2.minutes)
        for (value in 1..30) {
            counter.change(value)
            delay(3.seconds)
        }
        delay(5.minutes)
        for (one in watched) {
            val values = one.texts.map { it.toInt() }
            assertEquals(30, values.last())
            assertEquals(values.sorted(), values, "never an older state after a newer one")
        }
        assertEquals(1, setup.proxy.stats().proxiedObservations)
        watched.forEach { it.job.cancel() }
        delay(1.hours)
        assertEquals(0, setup.proxy.stats().proxiedObservations)
        setup.assertIdle()
    }
}
