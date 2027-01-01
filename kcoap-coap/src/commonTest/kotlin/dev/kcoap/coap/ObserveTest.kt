package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.NotificationOrder
import dev.kcoap.coap.client.ObserveCancellation
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.security.SecurityIdentity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.testkit.DatagramFate
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import dev.kcoap.transport.SessionEndReason
import dev.kcoap.transport.SessionId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

class ObserveTest {
    /** An observable counter whose state the test changes. */
    private class Counter(var value: Int = 0, var code: CoapCode = CoapCode.CONTENT) : ObservableResource("counter") {
        override suspend fun handleGet(context: RequestContext): CoapResponse =
            if (code.isSuccess) CoapResponse.content("$value").withOptions { maxAge(30) } else CoapResponse(code)

        fun change(newValue: Int) {
            value = newValue
            notifyObservers()
        }
    }

    private class NonCounter : ObservableResource("non") {
        var value = 0
        override val notificationType: CoapMessageType get() = CoapMessageType.NON
        override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content("$value")
    }

    @Test
    fun rfc7641Section3NotificationsArriveUntilTheCollectorStops() = runTest {
        val fixture = StackFixture(this)
        val counter = Counter()
        val server = fixture.server { add(counter) }
        val client = fixture.client()

        val received = async { client.observe(fixture.uri(server, "/counter")).take(4).toList() }
        runCurrent()
        delay(1.seconds)
        assertEquals(1, counter.observerCount)
        for (value in 1..3) {
            counter.change(value)
            delay(5.seconds)
        }
        assertEquals(listOf("0", "1", "2", "3"), received.await().map { it.payloadAsText() })
        delay(5.seconds)
        assertEquals(0, counter.observerCount, "deregistered (RFC 7641 §3.6)")

        val requests = fixture.traffic.mapNotNull { it.message }.filter { it.isRequest }
        assertEquals(listOf(0L, 1L), requests.map { it.options.observe })
        assertEquals(requests[0].tokenHex, requests[1].tokenHex, "deregistration uses the observation's token")
        val notifications = fixture.traffic.mapNotNull { it.message }.filter { it.isResponse && it.options.observe != null }
        val values = notifications.map { it.options.observe!! }
        assertEquals(values.sorted(), values, "strictly increasing sequence numbers (§4.4)")
        assertEquals(values.toSet().size, values.size)
        assertTrue(notifications.drop(1).all { it.type == CoapMessageType.CON })
        assertTrue(fixture.events.any { it is EndpointEvent.ObserverAdded })
        val removed = fixture.events.filterIsInstance<EndpointEvent.ObserverRemoved>().single()
        assertEquals(EndpointEvent.ObserverRemoved.Reason.DEREGISTERED, removed.reason)
        assertEquals("/counter", removed.path)
    }

    /**
     * §3.6: what was on its way when the client deregistered does not answer that, so the client goes on until it is
     * there.
     */
    @Test
    fun aNotificationIsNoAnswerToTheDeregistration() = runTest {
        val fixture = StackFixture(this)
        val counter = Counter()
        val server = fixture.server { add(counter) }
        var deregistrations = 0
        fixture.network.filter = { datagram ->
            val message = UdpMessageCodec.decode(datagram.bytes)
            // The first one is lost.
            !(message.isRequest && message.options.observe == 1L && deregistrations++ == 0)
        }
        assertEquals("0", fixture.client().observe(fixture.uri(server, "/counter")).first().payloadAsText())
        runCurrent()
        assertEquals(1, deregistrations)
        counter.change(1)
        runCurrent()
        assertEquals(1, counter.observerCount)
        delay(10.seconds)
        assertEquals(2, deregistrations)
        assertEquals(0, counter.observerCount)
    }

    @Test
    fun rfc7641Section3_6ForgettingAnObservationResetsTheNextNotification() = runTest {
        val fixture = StackFixture(this)
        val counter = Counter()
        val server = fixture.server { add(counter) }
        val client = fixture.client(CoapClientConfig { observeCancellation = ObserveCancellation.FORGET })

        assertEquals("0", client.observe(fixture.uri(server, "/counter")).first().payloadAsText())
        delay(1.seconds)
        assertEquals(1, counter.observerCount)
        counter.change(1)
        delay(5.seconds)
        assertEquals(0, counter.observerCount, "the client's RST removed the observer (§3.5)")
        assertTrue(fixture.traffic.any { it.message?.type == CoapMessageType.RST })
        val removed = fixture.events.filterIsInstance<EndpointEvent.ObserverRemoved>().single()
        assertEquals(EndpointEvent.ObserverRemoved.Reason.RESET, removed.reason)
        assertNull(removed.detail)
    }

    @Test
    fun rfc7641Section3_1CollectorsOfOneResourceShareOneRegistration() = runTest {
        val fixture = StackFixture(this)
        val counter = Counter()
        val server = fixture.server { add(counter) }
        val client = fixture.client()
        val uri = fixture.uri(server, "/counter")

        val first = async { client.observe(uri).take(2).toList() }
        val second = async { client.observe(uri).take(2).toList() }
        delay(1.seconds)
        counter.change(1)
        delay(1.seconds)
        assertEquals(listOf("0", "1"), first.await().map { it.payloadAsText() })
        assertEquals(listOf("0", "1"), second.await().map { it.payloadAsText() })
        assertEquals(1, fixture.traffic.count { it.message?.options?.observe == 0L && it.message.isRequest })
    }

    @Test
    fun rfc7641Section2ANonObservableResourceAnswersOnce() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server { resource("plain") { get { CoapResponse.content("once") } } }
        val client = fixture.client()

        val responses = client.observe(fixture.uri(server, "/plain")).toList()
        assertEquals(listOf("once"), responses.map { it.payloadAsText() })
        assertNull(fixture.traffic.mapNotNull { it.message }.last().options.observe)
    }

    @Test
    fun rfc7641Section3_2AnErrorNotificationEndsTheObservation() = runTest {
        val fixture = StackFixture(this)
        val counter = Counter()
        val server = fixture.server { add(counter) }
        val client = fixture.client()

        val responses = async { client.observe(fixture.uri(server, "/counter")).toList() }
        delay(1.seconds)
        counter.code = CoapCode.SERVICE_UNAVAILABLE
        counter.notifyObservers()
        assertEquals(listOf(CoapCode.CONTENT, CoapCode.SERVICE_UNAVAILABLE), responses.await().map { it.code })
        assertEquals(0, counter.observerCount)
        val error = fixture.traffic.mapNotNull { it.message }.last { it.code == CoapCode.SERVICE_UNAVAILABLE }
        assertNull(error.options.observe, "non-2.xx notifications have no Observe")
    }

    @Test
    fun rfc7641Section3_2RemovingTheResourceSends404() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server { resource("gone") { observable(); get { CoapResponse.content("here") } } }
        val client = fixture.client()

        val responses = async { client.observe(fixture.uri(server, "/gone")).toList() }
        delay(1.seconds)
        server.root.remove("gone")
        assertEquals(listOf(CoapCode.CONTENT, CoapCode.NOT_FOUND), responses.await().map { it.code })
        val removed = fixture.events.filterIsInstance<EndpointEvent.ObserverRemoved>().single()
        assertEquals(EndpointEvent.ObserverRemoved.Reason.RESOURCE_REMOVED, removed.reason)
    }

    @Test
    fun rfc7641Section4_1ErrorResponsesDoNotRegister() = runTest {
        val fixture = StackFixture(this)
        val counter = Counter(code = CoapCode.FORBIDDEN)
        val server = fixture.server { add(counter) }
        val client = fixture.client()

        assertEquals(listOf(CoapCode.FORBIDDEN), client.observe(fixture.uri(server, "/counter")).toList().map { it.code })
        assertEquals(0, counter.observerCount)
    }

    /** An observable resource whose handler returns [reply]. */
    private class Changing(var reply: CoapResponse) : ObservableResource("changing") {
        override suspend fun handleGet(context: RequestContext): CoapResponse = reply

        fun change(newReply: CoapResponse) {
            reply = newReply
            notifyObservers()
        }
    }

    private fun content(format: Int?, text: String = "x") =
        CoapResponse(CoapCode.CONTENT, OptionSet.build { format?.let { contentFormat(it) } }, text.encodeToByteArray())

    /** Observes [first] and then lets the handler return [second]: the codes that arrive, up to the end of the flow. */
    private suspend fun TestScope.codesOf(
        first: CoapResponse,
        second: CoapResponse,
        accept: Int? = null,
        qBlock: Boolean = false,
    ): List<CoapCode> {
        val fixture = StackFixture(this)
        val resource = Changing(first)
        val serverConfig = CoapServerConfig(qBlock = QBlockServerConfig(isEnabled = qBlock), amplification = AmplificationPolicy.OFF)
        val server = fixture.server(serverConfig) { add(resource) }
        val mode = if (qBlock) QBlockMode.ASSUME_SUPPORTED else QBlockMode.OFF
        val client = fixture.client(CoapClientConfig { this.qBlock = QBlockClientConfig(mode = mode) })
        val codes = mutableListOf<CoapCode>()
        val uri = CoapUri.parse(fixture.uri(server, "/changing"))
        val request = CoapRequest(CoapCode.GET, uri, OptionSet.build { accept?.let { accept(it) } })
        val observing = launch { client.observe(request).collect { codes += it.code } }
        delay(2.seconds)
        assertEquals(1, resource.observerCount)
        resource.change(first)
        delay(20.seconds)
        assertEquals(listOf(first.code, first.code), codes, "a notification in the registration's format arrives")
        resource.change(second)
        delay(20.seconds)
        if (observing.isActive) {
            assertEquals(1, resource.observerCount)
            observing.cancel()
        } else {
            assertEquals(0, resource.observerCount)
            assertEquals(
                EndpointEvent.ObserverRemoved.Reason.ERROR_RESPONSE,
                fixture.events.filterIsInstance<EndpointEvent.ObserverRemoved>().single().reason,
            )
        }
        return codes.drop(2)
    }

    /**
     * RFC 7641 §4.2: the Content-Format of a 2.xx notification MUST be the one of the initial response, else the server
     * SHOULD send 4.06 and MUST remove the observer. No format at all is another one than any format.
     */
    @Test
    fun rfc7641Section4_2ANotificationInAnotherContentFormatEndsTheObservationWith4_06() = runTest {
        val cbor = content(ContentFormat.CBOR)
        val text = content(ContentFormat.TEXT_PLAIN)
        val none = content(null)
        assertEquals(listOf(CoapCode.NOT_ACCEPTABLE), codesOf(cbor, text))
        assertEquals(listOf(CoapCode.NOT_ACCEPTABLE), codesOf(cbor, text, accept = ContentFormat.CBOR), "with Accept, as a GET would get")
        assertEquals(listOf(CoapCode.NOT_ACCEPTABLE), codesOf(cbor, none, accept = ContentFormat.CBOR))
        assertEquals(listOf(CoapCode.NOT_ACCEPTABLE), codesOf(cbor, none))
        assertEquals(listOf(CoapCode.NOT_ACCEPTABLE), codesOf(none, cbor))
        assertEquals(listOf(CoapCode.CONTENT), codesOf(none, content(null, "y")))
        assertEquals(listOf(CoapCode.CONTENT), codesOf(cbor, content(ContentFormat.CBOR, "y"), accept = ContentFormat.CBOR))
    }

    /** RFC 9177 §4.5: the same for notifications that go as Q-Block2 bodies. */
    @Test
    fun rfc7641Section4_2ANotificationBodyInAnotherContentFormatEndsTheObservationWith4_06() = runTest {
        val large = "x".repeat(3000)
        assertEquals(
            listOf(CoapCode.NOT_ACCEPTABLE),
            codesOf(content(ContentFormat.CBOR, large), content(ContentFormat.TEXT_PLAIN, large), qBlock = true),
        )
    }

    /** RFC 7252 §5.10.4: 4.06 is sent "unless another error code takes precedence for this response". */
    @Test
    fun rfc7252Section5_10_4AnErrorOfTheHandlerTakesPrecedenceOver4_06() = runTest {
        assertEquals(listOf(CoapCode.FORBIDDEN), codesOf(content(ContentFormat.CBOR), CoapResponse(CoapCode.FORBIDDEN), accept = ContentFormat.CBOR))
    }

    /**
     * RFC 7641 §3.2: a 2.03 carries no representation and so no format. It passes among notifications in any format,
     * and after a registration answered with 2.03 the first representation decides the format.
     */
    @Test
    fun rfc7641Section3_2AValidNotificationHasNoContentFormat() = runTest {
        val valid = CoapResponse(CoapCode.VALID, OptionSet.build { etag(byteArrayOf(1)) })
        assertEquals(listOf(CoapCode.VALID), codesOf(content(ContentFormat.CBOR), valid))

        val fixture = StackFixture(this)
        val resource = Changing(valid)
        val server = fixture.server { add(resource) }
        val codes = async { fixture.client().observe(fixture.uri(server, "/changing")).toList().map { it.code } }
        delay(1.seconds)
        for (reply in listOf(content(ContentFormat.CBOR), valid, content(ContentFormat.CBOR), content(ContentFormat.TEXT_PLAIN))) {
            resource.change(reply)
            delay(5.seconds)
        }
        assertEquals(listOf(CoapCode.VALID, CoapCode.CONTENT, CoapCode.VALID, CoapCode.CONTENT, CoapCode.NOT_ACCEPTABLE), codes.await())
    }

    @Test
    fun rfc7641Section4_5AnUnacknowledgedNotificationRemovesTheObserver() = runTest {
        val fixture = StackFixture(this)
        val counter = Counter()
        val server = fixture.server { add(counter) }
        val client = fixture.client()

        val received = Channel<CoapResponse>(Channel.UNLIMITED)
        val job = launch { client.observe(fixture.uri(server, "/counter")).collect { received.send(it) } }
        received.receive()
        // The client goes away without a word.
        fixture.network.filter = { it.from != fixture.address(client.endpoint) }
        counter.change(1)
        delay(100.seconds)
        assertEquals(0, counter.observerCount)
        assertTrue(fixture.events.any { it is EndpointEvent.TransmissionTimedOut })
        job.cancel()
    }

    @Test
    fun rfc7641Section4_5_2AChangeSupersedesTheOutstandingNotification() = runTest {
        val fixture = StackFixture(this)
        val counter = Counter()
        val server = fixture.server { add(counter) }
        val client = fixture.client()

        val received = Channel<String>(Channel.UNLIMITED)
        val job = launch { client.observe(fixture.uri(server, "/counter")).collect { received.send(it.payloadAsText()) } }
        assertEquals("0", received.receive())
        // The client's ACKs are lost for a while, so notification 1 stays outstanding.
        fixture.network.filter = { it.from != fixture.address(client.endpoint) }
        counter.change(1)
        delay(1.seconds)
        counter.change(2)
        counter.change(3)
        delay(1.seconds)
        fixture.network.filter = { true }
        delay(30.seconds)
        assertEquals("1", received.receive())
        assertEquals("3", received.receive(), "state 2 was skipped, the latest arrived")
        val fromServer = fixture.traffic.filter { it.from == fixture.address(server.endpoint) }.mapNotNull { it.message }
        val superseding = fromServer.last { it.payloadAsText() == "3" }
        assertTrue(fromServer.any { it.payloadAsText() == "1" && it.messageId != superseding.messageId }, "a new Message ID")
        assertTrue(fromServer.none { it.payloadAsText() == "2" })
        assertEquals(1, counter.observerCount)
        job.cancel()
    }

    /**
     * A departure from RFC 7641 §4.4, which wants the current value on a retransmission: the message goes again as it was,
     * since its state is still the latest. The value moves with the state (§4.5.2), so the client is never misled.
     */
    @Test
    fun rfc7641Section4_4ARetransmittedNotificationKeepsItsObserveValueUntilTheStateChanges() = runTest {
        val fixture = StackFixture(this)
        val counter = Counter()
        val server = fixture.server { add(counter) }
        val (first, second) = fixture.client() to fixture.client()
        for (client in listOf(first, second)) {
            backgroundScope.launch { client.observe(fixture.uri(server, "/counter")).collect {} }
            delay(1.seconds)
        }
        // The first client's ACKs are lost, and the second one's notification takes the next value of the counter.
        fixture.network.filter = { it.from != fixture.address(first.endpoint) }
        counter.change(1)
        delay(8.seconds)
        counter.change(2)
        delay(40.seconds)

        val toFirst = fixture.traffic
            .filter { it.from == fixture.address(server.endpoint) && it.to == fixture.address(first.endpoint) }
            .mapNotNull { it.message }
        val (old, new) = toFirst.drop(1).partition { it.payloadAsText() == "1" }
        assertTrue(old.size > 1 && new.size > 1, "both were retransmitted: ${old.size}, ${new.size}")
        for (copies in listOf(old, new)) {
            assertEquals(1, copies.map { it.messageId to it.options.observe }.distinct().size, "the same message again")
        }
        assertTrue(new.first().options.observe!! > old.first().options.observe!!, "a later value for the later state")
    }

    /** An observable value whose handler reads the value, then waits for [gate] while one is set. */
    private class Gated : ObservableResource("gated") {
        var value = 0
        var gate: CompletableDeferred<Unit>? = null

        override suspend fun handleGet(context: RequestContext): CoapResponse {
            val read = value
            gate?.await()
            return CoapResponse.content("$read")
        }

        fun change(newValue: Int) {
            value = newValue
            notifyObservers()
        }

        fun open() {
            gate?.complete(Unit)
            gate = null
        }
    }

    /**
     * RFC 7641 §4.1: a resource removed while the handler of a registration runs notifies nobody any more, so the
     * registration is answered like a plain GET, without Observe, and the server keeps no observer, with RFC 7959 and
     * with a Q-Block2 registration (RFC 9177 §4.5). One registered before the removal gets its 4.04 (§3.2).
     */
    @Test
    fun rfc7641Section4_1AResourceRemovedWhileItsRegistrationIsAnsweredHasNoObserver() = runTest {
        for (qBlock in listOf(false, true)) {
            val fixture = StackFixture(this)
            val gated = Gated()
            val config = CoapServerConfig(qBlock = QBlockServerConfig(isEnabled = qBlock), amplification = AmplificationPolicy.OFF)
            val server = fixture.server(config) { add(gated) }
            val peer = QBlockPeer.of(fixture, server)
            fun register(token: ByteArray) = CoapMessage.request(CoapCode.GET) {
                this.token = token
                options { uriPath("gated"); observe(0); if (qBlock) qBlock2(BlockOption(0, true, 6)) }
            }

            val early = peer.token()
            peer.send(register(early))
            assertEquals(0L, peer.drain().single().options.observe, "Q-Block $qBlock: registered while the resource is there")
            gated.gate = CompletableDeferred()
            val late = peer.token()
            peer.send(register(late))
            runCurrent()
            server.root.remove("gated")
            gated.open()
            val messages = peer.drain().filter { it.isResponse }

            assertEquals(CoapCode.NOT_FOUND, messages.single { it.hasToken(early) }.code, "Q-Block $qBlock")
            val answer = messages.single { it.hasToken(late) }
            assertEquals(CoapCode.CONTENT, answer.code, "Q-Block $qBlock: the handler's response")
            assertNull(answer.options.observe, "Q-Block $qBlock: the client must not wait for notifications")
            assertEquals(0, server.stats().observers, "Q-Block $qBlock: nothing counts against the observer limits")
            val removed = fixture.events.filterIsInstance<EndpointEvent.ObserverRemoved>()
            assertEquals(fixture.events.count { it is EndpointEvent.ObserverAdded }, removed.size, "Q-Block $qBlock: events in pairs")
            assertTrue(removed.all { it.reason == EndpointEvent.ObserverRemoved.Reason.RESOURCE_REMOVED && it.path == "/gated" }, "$removed")
        }
    }

    /**
     * RFC 7641 §4.5: the client eventually gets the latest state. A change while the registration's handler runs
     * comes after the state that handler read, but before the server lists the observer: once the registration
     * response went out, the change is notified, with RFC 7959 and with a Q-Block2 registration (RFC 9177 §4.5).
     */
    @Test
    fun rfc7641Section4_5AChangeWhileTheRegistrationIsAnsweredIsNotifiedOnceTheResponseWentOut() = runTest {
        for (qBlock in listOf(false, true)) {
            val fixture = StackFixture(this)
            val resource = Gated().apply { gate = CompletableDeferred() }
            val server = fixture.server(CoapServerConfig(amplification = AmplificationPolicy.OFF, qBlock = QBlockServerConfig(isEnabled = qBlock))) {
                add(resource)
            }
            val client = fixture.client(if (qBlock) CoapClientConfig { this.qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED) } else CoapClientConfig.Default)
            val received = mutableListOf<String>()
            val observation = launch { client.observe(fixture.uri(server, "/gated")).collect { received += it.payloadAsText() } }
            delay(1.seconds)

            resource.change(1)
            resource.open()
            delay(10.seconds)

            assertEquals(listOf("0", "1"), received, "Q-Block $qBlock: the latest state arrives")
            assertEquals(1, resource.observerCount)
            val registration = fixture.sentBy(client.endpoint).first { it.isRequest }
            assertEquals(qBlock, registration.options.qBlock2 != null, "Q-Block $qBlock: the registration")
            observation.cancel()
        }
    }

    /**
     * RFC 7641 §4.5: a change while the handler produces a notification is never lost. The server cannot know
     * whether the handler read the state before or after the change, so it notifies again once the notification
     * is out; here the handler read the state before, and the second notification carries the change.
     */
    @Test
    fun rfc7641Section4_5AChangeWhileANotificationIsProducedIsNotifiedAfterIt() = runTest {
        val fixture = StackFixture(this)
        val resource = Gated()
        val server = fixture.server { add(resource) }
        val client = fixture.client()
        val received = mutableListOf<String>()
        val observation = launch { client.observe(fixture.uri(server, "/gated")).collect { received += it.payloadAsText() } }
        delay(1.seconds)

        resource.gate = CompletableDeferred()
        resource.change(1)
        delay(1.seconds)
        resource.change(2)
        resource.open()
        delay(10.seconds)

        assertEquals(listOf("0", "1", "2"), received)
        observation.cancel()
    }

    /**
     * RFC 7641 §4.5: a change goes out once. Several coroutines that change a resource at once each schedule its
     * observers, and a schedule may come after the notification that already carries its change; it then sends
     * nothing, with RFC 7959 and with a Q-Block2 body (RFC 9177 §4.5). Scheduling the observers again without a
     * change is what such a late schedule does.
     */
    @Test
    fun rfc7641Section4_5AChangeThatIsAlreadyNotifiedIsNotNotifiedAgain() = runTest {
        for (qBlock in listOf(false, true)) {
            val fixture = StackFixture(this)
            val counter = Counter()
            val server = fixture.server(CoapServerConfig(amplification = AmplificationPolicy.OFF, qBlock = QBlockServerConfig(isEnabled = qBlock))) {
                add(counter)
            }
            val client = fixture.client(if (qBlock) CoapClientConfig { this.qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED) } else CoapClientConfig.Default)
            val received = mutableListOf<String>()
            val observation = launch { client.observe(fixture.uri(server, "/counter")).collect { received += it.payloadAsText() } }
            delay(1.seconds)
            counter.change(1)
            delay(5.seconds)

            server.observations.changed(counter)
            delay(10.seconds)

            assertEquals(listOf("0", "1"), received, "Q-Block $qBlock: one notification per change")
            val notifications = fixture.sentBy(server.endpoint).filter { it.isResponse && it.options.observe != null }
            assertEquals(2, notifications.mapNotNull { it.options.observe }.distinct().size, "Q-Block $qBlock: $notifications")
            observation.cancel()
        }
    }

    /**
     * A counter that changes once more, as another thread would, while the server prepares a notification: after
     * the notification began, before the handler reads the value. [notificationType] is read in between.
     */
    private class ChangingWhilePrepared : ObservableResource("racy") {
        var value = 0
        var changeWhilePrepared = false

        override val notificationType: CoapMessageType
            get() {
                if (changeWhilePrepared) {
                    changeWhilePrepared = false
                    value++
                    notifyObservers()
                }
                return CoapMessageType.CON
            }

        override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content("$value")
    }

    /**
     * RFC 7641 §4.5: a change counted before the handler of a notification runs is in that notification, so the
     * notification it scheduled meanwhile sends nothing; the client gets the latest state once.
     */
    @Test
    fun rfc7641Section4_5AChangeBeforeTheHandlerOfANotificationRunsIsNotNotifiedAgain() = runTest {
        val fixture = StackFixture(this)
        val resource = ChangingWhilePrepared()
        val server = fixture.server { add(resource) }
        val client = fixture.client()
        val received = mutableListOf<String>()
        val observation = launch { client.observe(fixture.uri(server, "/racy")).collect { received += it.payloadAsText() } }
        delay(1.seconds)

        resource.changeWhilePrepared = true
        resource.value = 1
        resource.notifyObservers()
        delay(10.seconds)

        assertEquals(listOf("0", "2"), received)
        val notifications = fixture.sentBy(server.endpoint).filter { it.isResponse && it.options.observe != null }
        assertEquals(2, notifications.mapNotNull { it.options.observe }.distinct().size, "$notifications")
        observation.cancel()
    }

    @Test
    fun rfc7641Section4_5NonConfirmableNotificationsAreRateLimitedAndConfirmableDaily() = runTest {
        val fixture = StackFixture(this)
        val resource = NonCounter()
        val server = fixture.server(CoapServerConfig(confirmableNotificationInterval = 1.hours)) { add(resource) }
        val client = fixture.client(CoapClientConfig { renewObservations = false })

        val received = Channel<String>(Channel.UNLIMITED)
        val job = launch { client.observe(fixture.uri(server, "/non")).collect { received.send(it.payloadAsText()) } }
        assertEquals("0", received.receive())
        resource.value = 1
        resource.notifyObservers()
        assertEquals("1", received.receive())
        // Two more changes within the 3-second interval: only the latest goes out, after it (§4.5.1).
        resource.value = 2
        resource.notifyObservers()
        resource.value = 3
        resource.notifyObservers()
        assertEquals("3", received.receive())
        val types = fixture.traffic.filter { it.from == fixture.address(server.endpoint) }.mapNotNull { it.message?.type }
        assertEquals(listOf(CoapMessageType.ACK, CoapMessageType.NON, CoapMessageType.NON), types)

        delay(2.hours)
        resource.value = 4
        resource.notifyObservers()
        assertEquals("4", received.receive())
        val last = fixture.traffic.last { it.from == fixture.address(server.endpoint) }.message!!
        assertEquals(CoapMessageType.CON, last.type, "a Confirmable notification after the interval")
        job.cancel()
    }

    /** RFC 7252 §4.5: however many notifications a server sends in NON_LIFETIME, the client takes them all. */
    @Test
    fun rfc7252Section4_5NotificationsDoNotFillTheClientsDeduplicationCache() = runTest {
        val fixture = StackFixture(this)
        val resource = NonCounter()
        val server = fixture.server { add(resource) }
        val bounded = fixture.endpointConfig().toBuilder().apply { maxDeduplicationEntriesPerPeer = 5 }.build()
        val client = fixture.client(endpointConfig = bounded)

        val received = mutableListOf<String>()
        val job = launch { client.observe(fixture.uri(server, "/non")).collect { received += it.payloadAsText() } }
        runCurrent()
        delay(1.seconds)
        for (value in 1..20) {
            resource.value = value
            resource.notifyObservers()
            delay(4.seconds)
        }

        assertEquals((0..20).map { "$it" }, received)
        assertEquals(emptyList(), fixture.events.filterIsInstance<EndpointEvent.LimitReached>())
        job.cancel()
    }

    /**
     * RFC 7641 §4.5: only a resource that asks for Non-confirmable notifications gets them; any other type an
     * [ObservableResource] subclass names, an ACK for instance, asks for Confirmable ones, as before PeerLink.
     */
    @Test
    fun rfc7641Section4_5AResourceThatNamesNeitherTypeGetsConfirmableNotifications() = runTest {
        val fixture = StackFixture(this)
        val resource = object : ObservableResource("ack") {
            var value = 0
            override val notificationType: CoapMessageType get() = CoapMessageType.ACK
            override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content("$value")
        }
        val server = fixture.server { add(resource) }
        val client = fixture.client()

        val received = Channel<String>(Channel.UNLIMITED)
        val job = launch { client.observe(fixture.uri(server, "/ack")).collect { received.send(it.payloadAsText()) } }
        assertEquals("0", received.receive())
        resource.value = 1
        resource.notifyObservers()
        assertEquals("1", received.receive())

        val types = fixture.traffic.filter { it.from == fixture.address(server.endpoint) }.mapNotNull { it.message?.type }
        assertEquals(listOf(CoapMessageType.ACK, CoapMessageType.CON), types)
        job.cancel()
    }

    private suspend fun kotlinx.coroutines.test.TestScope.notificationTypes(
        security: ServerMessageSecurity?,
        most: Int = CoapServerConfig.DEFAULT_MAX_NON_CONFIRMABLE_NOTIFICATIONS,
    ): List<CoapMessageType> {
        val fixture = StackFixture(this)
        val resource = NonCounter()
        val config = CoapServerConfig(
            security = security,
            nonConfirmableNotificationInterval = kotlin.time.Duration.ZERO,
            maxNonConfirmableNotifications = most,
        )
        val server = fixture.server(config) { add(resource) }
        val client = fixture.client()
        val received = Channel<String>(Channel.UNLIMITED)
        val job = launch { client.observe(fixture.uri(server, "/non")).collect { received.send(it.payloadAsText()) } }
        assertEquals("0", received.receive())
        for (value in 1..10) {
            resource.value = value
            resource.notifyObservers()
            assertEquals("$value", received.receive())
        }
        job.cancel()
        return fixture.traffic.filter { it.from == fixture.address(server.endpoint) }.mapNotNull { it.message?.type }.drop(1)
    }

    @Test
    fun rfc7641Section7NonConfirmableNotificationsToAnUnauthenticatedClientAreInterspersedWithConfirmableOnes() = runTest {
        assertEquals(List(8) { CoapMessageType.NON } + CoapMessageType.CON + CoapMessageType.NON, notificationTypes(security = null))
        val every = List(3) { listOf(CoapMessageType.NON, CoapMessageType.NON, CoapMessageType.CON) }.flatten()
        assertEquals(every + CoapMessageType.NON, notificationTypes(security = null, most = 2))
    }

    /** RFC 7641 §4.5: a client that went away gets no more than this many, and not those of a day. */
    @Test
    fun rfc7641Section4_5SoAreThoseToAnAuthenticatedClientAfterAsManyAsTheServerAllows() = runTest {
        val identified = object : ServerMessageSecurity {
            override suspend fun unprotectRequest(request: CoapMessage, peer: Endpoint) = object : SimpleUnprotected {
                override val message: CoapMessage = request
                override val identity = object : SecurityIdentity {
                    override val description: String = "authenticated"
                }

                override suspend fun protectResponse(response: CoapMessage): CoapMessage = response
            }
        }
        assertEquals(List(10) { CoapMessageType.NON }, notificationTypes(identified))
        val every = List(2) { List(4) { CoapMessageType.NON } + CoapMessageType.CON }.flatten()
        assertEquals(every, notificationTypes(identified, most = 4))
        assertEquals(List(10) { CoapMessageType.CON }, notificationTypes(identified, most = 0))
    }

    @Test
    fun rfc7959Section2_6LargeNotificationsAreCompletedWithBlock2() = runTest {
        val fixture = StackFixture(this)
        var version = 'a'
        val server = fixture.server {
            resource("large") {
                observable()
                get { CoapResponse.content(ByteArray(2500) { version.code.toByte() }) }
            }
        }
        val resource = server.root.child("large") as ObservableResource
        val client = fixture.client()

        val received = async { client.observe(fixture.uri(server, "/large")).take(2).toList() }
        delay(2.seconds)
        version = 'b'
        resource.notifyObservers()
        val bodies = received.await()
        assertEquals(listOf(2500, 2500), bodies.map { it.payloadSize })
        assertTrue(bodies[1].payload.all { it == 'b'.code.toByte() })
        val notifications = fixture.traffic.mapNotNull { it.message }.filter { it.options.observe != null && it.isResponse }
        assertTrue(notifications.all { it.options.block2?.number == 0L }, "only the first block is notified")
        val followUps = fixture.traffic.mapNotNull { it.message }.filter { it.isRequest && (it.options.block2?.number ?: 0) > 0 }
        assertTrue(followUps.all { it.options.observe == null })
    }

    @Test
    fun rfc7641Section3_4StaleNotificationsAreDropped() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        val client = fixture.client(CoapClientConfig { renewObservations = false })
        val clientAddress = fixture.address(client.endpoint)

        val received = Channel<String>(Channel.UNLIMITED)
        val job = launch {
            client.observe("coap://${transport.localEndpoint.host}:${transport.localEndpoint.port}/x").collect {
                received.send(it.payloadAsText())
            }
        }
        val registration = UdpMessageCodec.decode((transport.receive() as DatagramEvent.Received).datagram)
        suspend fun notify(type: CoapMessageType, mid: Int, observe: Long?, text: String) {
            val message = CoapMessage.response(registration, CoapCode.CONTENT) {
                this.type = type
                messageId = mid
                options { observe?.let { observe(it) } }
                payload(text)
            }
            transport.send(clientAddress, UdpMessageCodec.encode(message))
        }
        notify(CoapMessageType.ACK, registration.messageId, 100, "first")
        assertEquals("first", received.receive())
        notify(CoapMessageType.NON, 1, 99, "older")
        notify(CoapMessageType.NON, 2, 101, "newer")
        assertEquals("newer", received.receive(), "the older one was dropped")
        delay(200.seconds)
        notify(CoapMessageType.NON, 3, 50, "after silence")
        assertEquals("after silence", received.receive(), "128 s without notifications accept any value")
        notify(CoapMessageType.CON, 4, null, "final")
        assertEquals("final", received.receive())
        job.join()
    }

    @Test
    fun aResetRegistrationFailsTheFlow() = runTest {
        val fixture = StackFixture(this)
        // An endpoint without a server that receives: it resets requests (RFC 7252 §4.2).
        val plain = fixture.endpoint().also { it.attach() }
        val client = fixture.client()
        val address = fixture.address(plain)

        val error = assertFailsWith<CoapException> { client.observe("coap://${address.host}:${address.port}/x").toList() }
        assertEquals(CoapException.Reason.RESET, error.reason)
        assertFailsWith<IllegalArgumentException> {
            client.observe(CoapRequest(CoapCode.POST, CoapUri.parse("coap://${address.host}:${address.port}/x"))).toList()
        }
    }

    @Test
    fun rfc7252Section9_1_1AnEndedSessionEndsItsObservations() = runTest {
        val fixture = StackFixture(this)
        val counter = Counter()
        val server = fixture.server { add(counter) }
        val raw = fixture.transport()
        val session = Endpoint.Secure(SessionId(7), 1, raw.localEndpoint, PeerIdentity.PreSharedKey(byteArrayOf(1)))
        val serverTransport = server.endpoint.transport as dev.kcoap.testkit.InMemoryTransport

        val registration = CoapMessage.request(CoapCode.GET) {
            messageId = 1
            token = byteArrayOf(1)
            options {
                observe(0)
                uriPath("counter")
            }
        }
        serverTransport.inject(DatagramEvent.Received(session, UdpMessageCodec.encode(registration)))
        delay(1.seconds)
        assertEquals(1, counter.observerCount)
        serverTransport.inject(DatagramEvent.SessionEnded(session, SessionEndReason.TIMEOUT))
        delay(1.seconds)
        assertEquals(0, counter.observerCount)
        val removals = fixture.events.filterIsInstance<EndpointEvent.ObserverRemoved>()
        assertEquals(listOf(EndpointEvent.ObserverRemoved.Reason.SESSION_ENDED), removals.map { it.reason })
    }

    @Test
    fun theRequestContextCarriesTheChannelIdentity() = runTest {
        val fixture = StackFixture(this)
        val identities = Channel<PeerIdentity>(1)
        val server = fixture.server {
            resource("who") {
                get {
                    identities.send(peerIdentity)
                    assertFalse(isNotification)
                    CoapResponse.content("x")
                }
            }
        }
        val serverTransport = server.endpoint.transport as dev.kcoap.testkit.InMemoryTransport
        val identity = PeerIdentity.PreSharedKey("client-1".encodeToByteArray())
        val session = Endpoint.Secure(SessionId(3), 0, Endpoint.Udp("127.0.0.1", 9), identity)
        val request = CoapMessage.request(CoapCode.GET) {
            messageId = 1
            options { uriPath("who") }
        }
        serverTransport.inject(DatagramEvent.Received(session, UdpMessageCodec.encode(request)))
        assertEquals(identity, identities.receive())
        delay(1.seconds)
        // The response went to the session, which the in-memory network cannot reach.
        assertEquals(DatagramFate.UNREACHABLE, fixture.traffic.last().fate)
    }

    @Test
    fun rfc7641Section3_4SerialNumberArithmetic() {
        assertTrue(NotificationOrder.isNewer(1, 2))
        assertFalse(NotificationOrder.isNewer(2, 1))
        assertFalse(NotificationOrder.isNewer(5, 5))
        assertTrue(NotificationOrder.isNewer(0xFFFFFF, 0), "wraps around 2^24")
        assertFalse(NotificationOrder.isNewer(0, 0xFFFFFF))
        assertFalse(NotificationOrder.isNewer(0, 1L shl 23), "exactly 2^23 apart is not newer")
        val order = NotificationOrder()
        assertTrue(order.accept(10, 0.seconds))
        assertFalse(order.accept(9, 1.seconds))
        assertTrue(order.accept(11, 2.seconds))
        assertFalse(order.accept(11, 3.seconds))
        assertTrue(order.accept(3, 200.seconds))
    }

    @Test
    fun observingAFetchIsAllowed() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server {
            resource("query") {
                observable()
                fetch { CoapResponse.content("for ${payloadAsText()}") }
            }
        }
        val client = fixture.client()
        val request = CoapRequest.Builder(CoapCode.FETCH, CoapUri.parse(fixture.uri(server, "/query")))
            .payload("q").contentFormat(ContentFormat.TEXT_PLAIN).build()
        val first = client.observe(request).first()
        assertEquals("for q", first.payloadAsText())
        assertIs<ObservableResource>(server.root.child("query"))
    }
}
