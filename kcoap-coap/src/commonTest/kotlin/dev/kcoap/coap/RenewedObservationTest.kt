package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.testkit.RebindingTransport
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest

/**
 * Observations over UDP that register again (RFC 7641 §3.3.1), when their state got old and when the network changed
 * (§4.1): what a server that restarted, moved on or died does to them.
 */
class RenewedObservationTest {
    private class Gauge(var value: String = "0", private val maxAge: Long = 60) : ObservableResource("gauge") {
        override suspend fun handleGet(context: RequestContext): CoapResponse =
            CoapResponse.content(value).withOptions { maxAge(maxAge) }

        fun change(newValue: String) {
            value = newValue
            notifyObservers()
        }
    }

    /** What an observation brought until now, and how it ended. */
    private class Watched(val received: List<String>, val end: Deferred<Result<Unit>>) {
        /** Why the observation failed. */
        suspend fun reason(): CoapException.Reason = assertIs<CoapException>(end.await().exceptionOrNull()).reason

        fun cancel(): Unit = end.cancel()
    }

    private fun CoroutineScope.watch(client: CoapClient, uri: String = URI): Watched {
        val received = mutableListOf<String>()
        val end = async { runCatching { client.observe(uri).collect { received += it.payloadAsText() } } }
        return Watched(received, end)
    }

    private suspend fun StackFixture.start(gauge: Gauge?, config: CoapServerConfig = CoapServerConfig()): CoapServer =
        CoapServer(CoapEndpoint(network.attach(SERVER), test.backgroundScope, endpointConfig()), config) {
            gauge?.let { add(it) }
        }

    /** Ends without a word to anybody, as a power failure does. */
    private suspend fun CoapServer.vanish() {
        close()
        endpoint.close()
    }

    /** The registrations that were sent, each once however often it was transmitted. */
    private val StackFixture.registrations: List<StackFixture.Wire>
        get() = traffic.filter { it.message?.isRequest == true && it.message.options.observe == 0L }
            .distinctBy { it.message!!.messageId }

    private fun List<StackFixture.Wire>.pauses(): List<Duration> = map { it.at }.zipWithNext { a, b -> b - a }

    private fun assertPauses(expected: ClosedRange<Duration>, registrations: List<StackFixture.Wire>) {
        val pauses = registrations.pauses()
        assertTrue(pauses.isNotEmpty() && pauses.all { it in expected }, "$pauses")
    }

    @Test
    fun aServerThatRestartedGetsItsObserverBack() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.start(Gauge())
        val watched = watch(fixture.client())
        delay(10.seconds)
        server.vanish()
        val gauge = Gauge("5")
        fixture.start(gauge)
        delay(80.seconds)
        assertEquals(listOf("0", "5"), watched.received)
        assertEquals(1, gauge.observerCount)
        gauge.change("6")
        delay(1.seconds)
        assertEquals(listOf("0", "5", "6"), watched.received)
        assertEquals(2, fixture.registrations.size)
        assertEquals(1, fixture.registrations.map { it.message!!.tokenHex }.distinct().size, "§3.3.1: the same token")
        watched.cancel()
        delay(1.seconds)
        assertEquals(0, gauge.observerCount)
    }

    @Test
    fun noNewsIsNotPassedOn() = runTest {
        val fixture = StackFixture(this)
        val gauge = Gauge()
        fixture.start(gauge)
        val client = fixture.client()
        val watched = watch(client)
        delay(10.minutes)
        assertEquals(listOf("0"), watched.received)
        assertTrue(fixture.registrations.size in 8..10, "${fixture.registrations}")
        assertEquals(1, gauge.observerCount, "the registration replaces the one before (§4.1)")

        val late = watch(client)
        delay(1.seconds)
        assertEquals(listOf("0"), late.received, "it is news to who comes later")
        gauge.change("0")
        delay(1.seconds)
        assertEquals(listOf("0", "0"), watched.received, "what the server sends on its own is passed on")
        listOf(watched, late).forEach { it.cancel() }
    }

    /** 5 to 15 seconds after Max-Age, as chance has it, and not more than once a minute and a bit. */
    @Test
    fun theMaxAgeSaysWhen() = runTest {
        for ((maxAge, expected) in listOf(
            0L to 65.seconds..75.seconds,
            60L to 65.seconds..75.seconds,
            600L to 605.seconds..615.seconds,
        )) {
            val fixture = StackFixture(this)
            fixture.start(Gauge(maxAge = maxAge))
            val watched = watch(fixture.client())
            delay(2.hours)
            assertPauses(expected, fixture.registrations)
            assertTrue(fixture.registrations.pauses().distinct().size > 1, "clients that began together drift apart")
            watched.cancel()
        }
    }

    @Test
    fun aNotificationPutsItOff() = runTest {
        val fixture = StackFixture(this)
        val gauge = Gauge()
        fixture.start(gauge)
        val watched = watch(fixture.client())
        repeat(20) {
            delay(50.seconds)
            gauge.change("$it")
        }
        delay(1.seconds)
        assertEquals(21, watched.received.size)
        assertEquals(1, fixture.registrations.size)
        watched.cancel()
    }

    /** A large state over a slow link would be too old already when it is complete, and be downloaded without end. */
    @Test
    fun aLongDownloadPutsItOffForLonger() = runTest {
        val fixture = StackFixture(this)
        fixture.network.conditions = LinkConditions(latency = 1.seconds)
        val large = Gauge("x".repeat(40 * 1024), maxAge = 5)
        fixture.start(large)
        val watched = watch(fixture.client())
        delay(6.hours)
        // The first of the 40 blocks comes with the registration. Each takes 2 seconds.
        assertPauses(860.seconds..861.seconds, fixture.registrations)
        assertEquals(1, watched.received.size)
        watched.cancel()
    }

    @Test
    fun itCanBeTurnedOff() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.start(Gauge())
        val config = CoapClientConfig { renewObservations = false }
        assertFalse(config.toBuilder().build().renewObservations)
        val client = fixture.client(config)
        val watched = watch(client)
        delay(1.hours)
        server.vanish()
        val gauge = Gauge("5")
        fixture.start(gauge)
        delay(1.hours)
        assertEquals(listOf("0"), watched.received)
        assertEquals(1, fixture.registrations.size)

        // The application may still ask for it.
        client.endpoint.networkChanged()
        delay(1.seconds)
        assertEquals(listOf("0", "5"), watched.received)
        delay(1.hours)
        assertEquals(2, fixture.registrations.size)
        watched.cancel()
    }

    @Test
    fun aServerThatIsGoneFailsTheObservation() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.start(Gauge())
        val watched = watch(fixture.client())
        delay(10.seconds)
        server.vanish()
        assertEquals(CoapException.Reason.TRANSMISSION_TIMEOUT, watched.reason())
        // At most 75 seconds until it asks, and MAX_TRANSMIT_WAIT (RFC 7252 §4.8.2) until it gives up.
        assertTrue(fixture.now < 170.seconds, "${fixture.now}")
        assertEquals(listOf("0"), watched.received)
    }

    /** Something acknowledges the registration and never answers it. */
    @Test
    fun aServerThatOnlyAcknowledgesFailsTheObservation() = runTest {
        val fixture = StackFixture(this)
        val peer = fixture.scriptedServer { index, request ->
            if (index == 0) request.notification(7, "0") else CoapMessage.empty(CoapMessageType.ACK, request.messageId)
        }
        val watched = watch(fixture.client(CoapClientConfig { requestTimeout = 20.seconds }), peer)
        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, watched.reason())
        val asked = fixture.registrations.last().at
        assertEquals(20.seconds, fixture.now - asked)
    }

    @Test
    fun aServerThatForgotTheResourceEndsTheObservation() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.start(Gauge())
        val client = fixture.client()
        val codes = async {
            val codes = mutableListOf<CoapCode>()
            client.observe(URI).collect { codes += it.code }
            codes
        }
        delay(10.seconds)
        server.vanish()
        fixture.start(null)
        assertEquals(listOf(CoapCode.CONTENT, CoapCode.NOT_FOUND), codes.await())
    }

    @Test
    fun aLostAnswerIsAskedForAgain() = runTest {
        val fixture = StackFixture(this)
        val gauge = Gauge()
        fixture.start(gauge)
        val watched = watch(fixture.client())
        delay(10.seconds)
        gauge.value = "1"
        var lost = 0
        fixture.network.filter = { it.from != SERVER || lost++ >= 3 }
        delay(3.minutes)
        assertEquals(listOf("0", "1"), watched.received)
        watched.cancel()
    }

    /**
     * A restarted server counts from somewhere else, and its values may look older than what the client has (§3.4). In the
     * ACK for the registration they are the newest anyway.
     */
    @Test
    fun anOlderValueInTheAcknowledgementIsTheNewestState() = runTest {
        val fixture = StackFixture(this)
        val peer = fixture.scriptedServer { index, request ->
            if (index == 0) request.notification(1000, "0") else request.notification(3, "after the restart")
        }
        val watched = watch(fixture.client(), peer)
        delay(80.seconds)
        assertEquals(listOf("0", "after the restart"), watched.received)
        watched.cancel()
    }

    /** In a message of its own it cannot be told from one that was overtaken, until 128 seconds are over (§3.4). */
    @Test
    fun anOlderValueInASeparateResponseCountsFromTheSecondOneOn() = runTest {
        val fixture = StackFixture(this)
        val peer = fixture.scriptedServer { index, request ->
            if (index == 0) return@scriptedServer request.notification(1000, "0")
            backgroundScope.launch {
                delay(3.seconds)
                send(request.notification(2L + index, "after the restart", CoapMessageType.CON))
            }
            CoapMessage.empty(CoapMessageType.ACK, request.messageId)
        }
        val watched = watch(fixture.client(), peer)
        delay(80.seconds)
        assertEquals(listOf("0"), watched.received)
        delay(80.seconds)
        assertEquals(listOf("0", "after the restart"), watched.received)
        watched.cancel()
    }

    /** RFC 9175 §2.3, RFC 7641 §7: a server asks a client that it does not know any more to show that it receives there. */
    @Test
    fun aServerThatWantsAnEchoGetsIt() = runTest {
        val fixture = StackFixture(this)
        val careful = CoapServerConfig(amplification = AmplificationPolicy.ALL_RESPONSES)
        val server = fixture.start(Gauge(), careful)
        val watched = watch(fixture.client())
        delay(10.seconds)
        assertEquals(2, fixture.registrations.size)
        server.vanish()
        val gauge = Gauge("5")
        fixture.start(gauge, careful)
        delay(80.seconds)
        assertEquals(listOf("0", "5"), watched.received)
        assertEquals(1, gauge.observerCount)
        assertEquals(4, fixture.registrations.size)
        watched.cancel()
    }

    @Test
    fun aServerThatAlwaysWantsAnotherEchoEndsTheObservation() = runTest {
        val fixture = StackFixture(this)
        val peer = fixture.scriptedServer { index, request ->
            if (index == 0) return@scriptedServer request.notification(7, "0")
            CoapMessage.response(request, CoapCode.UNAUTHORIZED) {
                type = CoapMessageType.ACK
                messageId = request.messageId
                options { echo(byteArrayOf(index.toByte())) }
            }
        }
        val client = fixture.client()
        val last = async { client.observe(peer).first { !it.isSuccess } }
        assertEquals(CoapCode.UNAUTHORIZED, last.await().code)
        assertEquals(1 + 1 + 2, fixture.registrations.size, "the renewal is repeated twice at most")
    }

    /** An Echo value for the next request, and an ETag that the server counts up with each answer. */
    @Test
    fun whatDiffersInEachAnswerIsNoNews() = runTest {
        val fixture = StackFixture(this)
        val peer = fixture.scriptedServer { index, request ->
            request.notification(7L + index, "0").toBuilder().options {
                echo(byteArrayOf(index.toByte()))
                etag(byteArrayOf(index.toByte()))
            }.build()
        }
        val watched = watch(fixture.client(), peer)
        delay(5.minutes)
        assertTrue(fixture.registrations.size >= 4)
        assertEquals(listOf("0"), watched.received)
        watched.cancel()
    }

    /** A large representation is downloaded again to see whether it is news. */
    @Test
    fun aLargeRepresentationIsNoNewsEither() = runTest {
        val fixture = StackFixture(this)
        val gauge = Gauge("x".repeat(3000))
        fixture.start(gauge)
        val watched = watch(fixture.client())
        delay(4.minutes)
        assertEquals(listOf(3000), watched.received.map { it.length })
        gauge.value = "y".repeat(2000)
        delay(80.seconds)
        assertEquals(listOf(3000, 2000), watched.received.map { it.length })
        watched.cancel()
    }

    // ---------------------------------------------------------------- a changed network

    /** RFC 7641 §4.1: the server knows an observer by its address, so one that moved has to register from the new one. */
    @Test
    fun aClientWithANewAddressRegistersFromThere() = runTest {
        val fixture = StackFixture(this)
        val gauge = Gauge(maxAge = 3600)
        fixture.start(gauge)
        val transport =
            RebindingTransport(fixture.transport(), fixture.transport(), switchAt = 1, oldAddressReceives = false)
        val client = CoapClient(CoapEndpoint(transport, backgroundScope, fixture.endpointConfig()))
        val watched = watch(client)
        delay(10.seconds)
        assertTrue(transport.isRebound)
        gauge.value = "1"
        client.endpoint.networkChanged()
        delay(1.seconds)
        assertEquals(listOf("0", "1"), watched.received, "at once, whatever the Max-Age is")
        val addresses = listOf<Endpoint>(transport.first.localEndpoint, transport.second.localEndpoint)
        assertEquals(addresses, fixture.registrations.map { it.from })
        gauge.change("2")
        delay(5.minutes)
        assertEquals(listOf("0", "1", "2"), watched.received)
        assertEquals(1, gauge.observerCount, "nobody acknowledged at the old address")
        watched.cancel()
    }

    /** The registration was sent for the last time already, and would only time out. */
    @Test
    fun aChangeDuringTheRegistrationSendsItOnceMore() = runTest {
        val fixture = StackFixture(this)
        val gauge = Gauge()
        fixture.start(gauge)
        val client = fixture.client()
        var isOffline = true
        fixture.network.filter = { !isOffline }
        val watched = watch(client)
        delay(50.seconds)
        isOffline = false
        delay(5.seconds)
        assertEquals(emptyList(), watched.received)
        client.endpoint.networkChanged()
        delay(1.seconds)
        assertEquals(listOf("0"), watched.received)
        assertEquals(1, gauge.observerCount)
        assertEquals(2, fixture.registrations.size)
        gauge.change("1")
        delay(1.seconds)
        assertEquals(listOf("0", "1"), watched.received)
        watched.cancel()
    }

    /**
     * Until the ACK comes, a notification may be from the registration before, as from the network that the client just
     * left. It is passed on and does not stop the new one, which the server may not have got.
     */
    @Test
    fun aNotificationOfTheRegistrationBeforeDoesNotAnswerTheNextOne() = runTest {
        for (isLost in listOf(false, true)) {
            val fixture = StackFixture(this)
            val peer = fixture.scriptedServer { index, request ->
                when {
                    index == 0 -> request.notification(7, "0")
                    index == 1 || isLost -> request.notification(7L + index, "1", CoapMessageType.NON)
                    else -> request.notification(7L + index, "1")
                }
            }
            val watched = watch(fixture.client(), peer)
            if (isLost) {
                assertEquals(CoapException.Reason.TRANSMISSION_TIMEOUT, watched.reason())
                assertEquals("0", watched.received.first())
                continue
            }
            delay(90.seconds)
            assertEquals(listOf("0", "1"), watched.received, "the answer says nothing new then")
            val sent = fixture.traffic.mapNotNull { it.message }.filter { it.isRequest }
            assertEquals(listOf(1, 2), sent.groupBy { it.messageId }.values.map { it.size })
            watched.cancel()
        }
    }

    /** RFC 7252 §5.2.2: a separate response may overtake the ACK, or come without it when that is lost. */
    @Test
    fun anAnswerThatOvertakesTheAcknowledgementIsEnough() = runTest {
        val fixture = StackFixture(this)
        val peer = fixture.scriptedServer { index, request ->
            when (index) {
                1 -> request.notification(8, "1", CoapMessageType.CON)
                2 -> CoapMessage.empty(CoapMessageType.ACK, request.messageId)
                else -> request.notification(7L + index, if (index == 0) "0" else "1")
            }
        }
        val watched = watch(fixture.client(CoapClientConfig { requestTimeout = 30.seconds }), peer)
        delay(5.minutes)
        assertEquals(listOf("0", "1"), watched.received)
        assertTrue(watched.end.isActive)
        watched.cancel()
    }

    @Test
    fun manyChangesAtOnceAreOne() = runTest {
        val fixture = StackFixture(this)
        fixture.start(Gauge(maxAge = 3600))
        val client = fixture.client()
        val watched = watch(client)
        delay(1.seconds)
        repeat(100) { client.endpoint.networkChanged() }
        delay(1.seconds)
        assertTrue(fixture.registrations.size in 2..3, "${fixture.registrations.size}")
        assertEquals(listOf("0"), watched.received)
        watched.cancel()
        client.endpoint.close()
        client.endpoint.networkChanged()
    }

    /** An observation that began after the change knows the new network already. */
    @Test
    fun anObservationThatBeginsLaterDoesNotHearOfIt() = runTest {
        val fixture = StackFixture(this)
        fixture.start(Gauge())
        val client = fixture.client()
        client.endpoint.networkChanged()
        val watched = watch(client)
        delay(1.seconds)
        assertEquals(1, fixture.registrations.size)
        watched.cancel()
    }

    /** RFC 8323 §3.4, §5.4: a Ping finds out whether the connection still leads anywhere. */
    @Test
    fun aConnectionIsCheckedWhenTheNetworkChanged() = runTest {
        for (isGone in listOf(false, true)) {
            val fixture = ReliableFixture(this)
            val gauge = Gauge()
            var isSilent = false
            val silence = object : MessageInterceptor {
                override fun onSend(to: Endpoint, message: CoapMessage): CoapMessage? = message.takeIf { !isSilent }
            }
            fixture.server(endpointConfig = fixture.endpointConfig(interceptors = listOf(silence))) { add(gauge) }
            val connections = ReliableTransportConfig(pingTimeout = 5.seconds)
            val client = fixture.client(endpointConfig = fixture.endpointConfig(connections))
            val watched = watch(client, fixture.uri("/gauge"))
            // Not when the server sends a Ping of its own, every ten minutes: that says enough.
            delay(55.minutes)
            val registrations = fixture.sent(CoapCode.GET, byServer = false)
            assertEquals(1, registrations.size, "a connection that is open says enough (RFC 8323 Appendix A.3)")
            assertEquals(0, fixture.sent(CoapCode.PING, byServer = false).size)
            isSilent = isGone
            client.endpoint.networkChanged()
            val asked = fixture.now
            delay(1.seconds)
            assertEquals(1, fixture.sent(CoapCode.PING, byServer = false).size)
            if (isGone) {
                assertEquals(CoapException.Reason.CONNECTION_CLOSED, watched.reason())
                assertEquals(5.seconds, fixture.now - asked)
            } else {
                delay(1.minutes)
                gauge.change("1")
                delay(1.seconds)
                assertEquals(listOf("0", "1"), watched.received)
                watched.cancel()
            }
        }
    }

    // ---------------------------------------------------------------- a server that answers from a script

    private interface Script {
        /** Sends [message] to the client that asked last. */
        suspend fun send(message: CoapMessage)
    }

    private fun CoapMessage.notification(
        observe: Long,
        text: String,
        type: CoapMessageType = CoapMessageType.ACK,
    ): CoapMessage {
        val request = this
        return CoapMessage.response(request, CoapCode.CONTENT) {
            this.type = type
            messageId = if (type == CoapMessageType.ACK) request.messageId else 5000 + observe.toInt()
            options { observe(observe) }
            payload(text)
        }
    }

    /** Answers the request with each index as [answer] says, and returns the URI to ask. */
    private suspend fun StackFixture.scriptedServer(answer: suspend Script.(Int, CoapMessage) -> CoapMessage): String {
        val transport = transport()
        test.backgroundScope.launch {
            var index = 0
            while (true) {
                val event = transport.receive() as DatagramEvent.Received
                val request = UdpMessageCodec.decode(event.datagram)
                if (!request.isRequest) continue
                val script = object : Script {
                    override suspend fun send(message: CoapMessage) =
                        transport.send(event.from, UdpMessageCodec.encode(message))
                }
                script.send(script.answer(index++, request))
            }
        }
        return transport.uri("/gauge")
    }

    private companion object {
        val SERVER = Endpoint.Udp("192.0.2.7", 5683)
        const val URI = "coap://192.0.2.7/gauge"
    }
}
