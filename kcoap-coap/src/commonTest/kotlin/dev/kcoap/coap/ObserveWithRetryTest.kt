package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.observeWithRetry
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.ZERO
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest

/** [observeWithRetry]: when it begins again, and when it does not. */
class ObserveWithRetryTest {
    private class Gauge(var value: Int = 0) : ObservableResource("gauge") {
        override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content("$value")

        fun change(newValue: Int) {
            value = newValue
            notifyObservers()
        }
    }

    private class Watched(
        scope: CoroutineScope,
        client: CoapClient,
        uri: String,
        now: () -> Duration,
        pause: ClosedRange<Duration>? = null,
    ) {
        val received = mutableListOf<String>()
        val interruptions = mutableListOf<Pair<Duration, CoapException.Reason>>()

        private val request = CoapRequest(CoapCode.GET, CoapUri.parse(uri))
        private val onInterruption = { cause: CoapException -> interruptions += now() to cause.reason }
        val job = scope.launch {
            val flow = if (pause == null) {
                client.observeWithRetry(request, onInterruption = onInterruption)
            } else {
                client.observeWithRetry(request, pause, onInterruption = onInterruption)
            }
            flow.collect { received += it.payloadAsText() }
        }
    }

    private suspend fun StackFixture.start(gauge: Gauge): CoapServer =
        CoapServer(CoapEndpoint(network.attach(SERVER), test.backgroundScope, endpointConfig())) { add(gauge) }

    private val StackFixture.registrations: List<Duration>
        get() = traffic.filter { it.message?.isRequest == true && it.message.options.observe == 0L }
            .distinctBy { it.message!!.messageId }.map { it.at }

    @Test
    fun itGoesOnWhenTheServerIsBack() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.start(Gauge())
        val watched = Watched(this, fixture.client(), URI, { fixture.now })
        delay(10.seconds)
        server.close()
        server.endpoint.close()
        delay(1.hours)
        assertEquals(listOf("0"), watched.received)
        assertTrue(watched.interruptions.size in 18..30, "${watched.interruptions}")
        assertEquals(setOf(CoapException.Reason.TRANSMISSION_TIMEOUT), watched.interruptions.map { it.second }.toSet())

        val gauge = Gauge(5)
        fixture.start(gauge)
        delay(1.5.minutes)
        assertEquals(listOf("0", "5"), watched.received)
        gauge.change(6)
        delay(1.seconds)
        assertEquals(listOf("0", "5", "6"), watched.received)
        watched.job.cancel()
        delay(1.seconds)
        assertEquals(0, gauge.observerCount)
    }

    /** Each pause is between the plain one and half as much again, and a notification begins anew. */
    @Test
    fun thePausesGrowUntilSomethingArrives() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        var isThere = false
        fixture.resetting(transport) { isThere }
        val watched = Watched(this, fixture.client(), transport.uri(), { fixture.now }, 1.seconds..20.seconds)
        delay(2.minutes)
        val pauses = fixture.registrations.zipWithNext { a, b -> b - a }
        listOf(1, 2, 4, 8, 16, 20, 20).zip(pauses).forEach { (plain, pause) ->
            assertTrue(pause in plain.seconds..(plain * 1.5).seconds, "$pauses")
        }
        assertEquals(setOf(CoapException.Reason.RESET), watched.interruptions.map { it.second }.toSet())

        isThere = true
        delay(40.seconds)
        assertEquals(listOf("there"), watched.received)
        isThere = false
        val before = watched.interruptions.size
        delay(3.minutes)
        val (failed, _) = watched.interruptions[before]
        val next = fixture.registrations.first { it > failed }
        assertTrue(next - failed in 1.seconds..1.5.seconds, "${next - failed}")
        watched.job.cancel()
    }

    @Test
    fun aChangedNetworkEndsThePause() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        fixture.resetting(transport) { false }
        val client = fixture.client()
        val watched = Watched(this, client, transport.uri(), { fixture.now }, 1.hours..5.hours)
        delay(1.minutes)
        assertEquals(listOf(ZERO), fixture.registrations)
        client.endpoint.networkChanged()
        delay(1.seconds)
        assertEquals(listOf(ZERO, 1.minutes), fixture.registrations)
        assertEquals(2, watched.interruptions.size)
        watched.job.cancel()
    }

    @Test
    fun withoutKeysItEndsAfterTheSecondTry() = runTest {
        val fixture = StackFixture(this)
        val client = fixture.client(CoapClientConfig { security = NoKeys })
        val interruptions = mutableListOf<CoapException.Reason>()
        val failure = assertFailsWith<CoapException> {
            client.observeWithRetry(CoapRequest(CoapCode.GET, CoapUri.parse(URI))) { interruptions += it.reason }
                .collect { }
        }
        assertEquals(CoapException.Reason.SECURITY, failure.reason)
        assertEquals(listOf(CoapException.Reason.SECURITY), interruptions)
        assertTrue(fixture.now in 2.seconds..3.seconds, "${fixture.now}")
    }

    /** What changed while it was busy is not waited for. */
    @Test
    fun aNetworkThatChangedMeanwhileSparesThePause() = runTest {
        val fixture = StackFixture(this)
        val client = fixture.client(CoapClientConfig { security = NoKeys })
        val asked = mutableListOf<Duration>()
        val request = CoapRequest(CoapCode.GET, CoapUri.parse(URI))
        val flow = client.observeWithRetry(request, 1.hours..5.hours, renewKeys = {
            asked += fixture.now
            delay(10.seconds)
            if (asked.size == 1) client.endpoint.networkChanged()
            throw CoapException("no answer", CoapException.Reason.TRANSMISSION_TIMEOUT)
        })
        val job = launch { flow.collect { } }
        delay(1.minutes)
        assertEquals(emptyList(), asked, "after the pause")
        delay(5.hours)
        assertEquals(10.seconds, asked[1] - asked[0])
        assertTrue(asked[2] - asked[1] > 1.hours, "$asked")
        job.cancel()
    }

    /** Anybody may have sent it, and it may be a slip: RFC 8516 §5. */
    @Test
    fun aVeryLongWaitIsCutShort() = runTest {
        for (end in listOf("time", "network", "close")) {
            val fixture = StackFixture(this)
            var isBusy = true
            val busy = CoapResponse.error(CoapCode.SERVICE_UNAVAILABLE).withOptions { maxAge(4_000_000_000) }
            val server = fixture.server {
                add(object : ObservableResource("state") {
                    override suspend fun handleGet(context: RequestContext) =
                        if (isBusy) busy else CoapResponse.content("on")
                })
            }
            val client = fixture.client()
            val received = mutableListOf<CoapCode>()
            val request = CoapRequest(CoapCode.GET, CoapUri.parse(fixture.uri(server, "/state")))
            val result = async { runCatching { client.observeWithRetry(request).collect { received += it.code } } }
            delay(59.minutes)
            isBusy = false
            assertEquals(listOf(CoapCode.SERVICE_UNAVAILABLE), received)
            when (end) {
                "time" -> delay(2.minutes)
                "network" -> client.endpoint.networkChanged()
                else -> client.endpoint.close()
            }
            delay(1.seconds)
            if (end == "close") {
                assertEquals(CoapException.Reason.CLOSED, (result.await().exceptionOrNull() as CoapException).reason)
            } else {
                assertEquals(listOf(CoapCode.SERVICE_UNAVAILABLE, CoapCode.CONTENT), received, end)
                result.cancel()
            }
        }
    }

    @Test
    fun whatCannotWorkIsNotTriedForEver() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server {
            add(object : ObservableResource("large") {
                override suspend fun handleGet(context: RequestContext) = CoapResponse.content("x".repeat(5000))
            })
        }
        val client = fixture.client(CoapClientConfig { maxResponseBodySize = 3000 })
        for ((uri, reason, attempts) in listOf(
            Triple(fixture.uri(server, "/large"), CoapException.Reason.BLOCKWISE_FAILED, 3),
            // The default resolver knows no names.
            Triple("coap://device.example/large", CoapException.Reason.UNRESOLVED_HOST, 1),
        )) {
            var interruptions = 0
            val failure = assertFailsWith<CoapException> {
                client.observeWithRetry(CoapRequest(CoapCode.GET, CoapUri.parse(uri))) { interruptions++ }.collect { }
            }
            assertEquals(reason, failure.reason)
            assertEquals(attempts - 1, interruptions)
        }
    }

    /** A connection tells when it ends; the next registration opens another one. */
    @Test
    fun itOpensAnotherConnection() = runTest {
        val fixture = ReliableFixture(this)
        val first = fixture.server { add(Gauge()) }
        val watched = Watched(this, fixture.client(), fixture.uri("/gauge"), { fixture.now })
        delay(1.minutes)
        first.close()
        first.endpoint.close()
        fixture.server { add(Gauge(1)) }
        delay(4.seconds)
        assertEquals(listOf("0", "1"), watched.received)
        assertEquals(listOf(CoapException.Reason.CONNECTION_CLOSED), watched.interruptions.map { it.second })
        watched.job.cancel()
    }

    @Test
    fun whatTheServerWantsIsNotAskedAgain() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server { resource("plain") { get { CoapResponse.content("once") } } }
        val client = fixture.client()
        suspend fun observe(path: String) =
            client.observeWithRetry(CoapRequest(CoapCode.GET, CoapUri.parse(fixture.uri(server, path))))
                .toList().map { it.code }
        assertEquals(listOf(CoapCode.NOT_FOUND), observe("/none"))
        assertEquals(listOf(CoapCode.CONTENT), observe("/plain"), "it cannot be observed")
        assertEquals(2, fixture.registrations.size)
    }

    /** Errors that may pass are passed on, and the flow goes on after them, at the earliest when they say. */
    @Test
    fun itGoesOnAfterAnErrorThatMayPass() = runTest {
        val fixture = StackFixture(this)
        var answer = CoapResponse.content("on")
        val state = object : ObservableResource("state") {
            override suspend fun handleGet(context: RequestContext): CoapResponse = answer
        }
        val server = fixture.server { add(state) }
        val client = fixture.client()
        val received = mutableListOf<CoapCode>()
        val interruptions = mutableListOf<CoapException>()
        val request = CoapRequest(CoapCode.GET, CoapUri.parse(fixture.uri(server, "/state")))
        val job = launch { client.observeWithRetry(request) { interruptions += it }.collect { received += it.code } }
        delay(1.seconds)
        val waits = mapOf(
            CoapResponse.error(CoapCode.INTERNAL_SERVER_ERROR) to 2.seconds..3.seconds,
            CoapResponse.error(CoapCode.BAD_GATEWAY) to 2.seconds..3.seconds,
            CoapResponse.error(CoapCode.GATEWAY_TIMEOUT) to 2.seconds..3.seconds,
            CoapResponse.error(CoapCode.SERVICE_UNAVAILABLE).withOptions { maxAge(20) } to 22.seconds..23.seconds,
            CoapResponse.tooManyRequests(40.seconds) to 42.seconds..43.seconds,
        )
        for ((error, wait) in waits) {
            received.clear()
            answer = error
            val failed = fixture.now
            state.notifyObservers()
            delay(1.seconds)
            answer = CoapResponse.content("on")
            delay(1.minutes)
            assertEquals(listOf(error.code, CoapCode.CONTENT), received)
            val next = fixture.registrations.first { it > failed }
            assertTrue(next - failed in wait, "${error.code}: ${next - failed}")
        }
        assertEquals(emptyList(), interruptions)
        answer = CoapResponse.error(CoapCode.FORBIDDEN)
        state.notifyObservers()
        job.join()
        assertEquals(CoapCode.FORBIDDEN, received.last())
    }

    @Test
    fun aClosedEndpointEndsIt() = runTest {
        val fixture = StackFixture(this)
        fixture.start(Gauge())
        val client = fixture.client()
        val interruptions = mutableListOf<CoapException>()
        val flow = client.observeWithRetry(CoapRequest(CoapCode.GET, CoapUri.parse(URI))) { interruptions += it }
        val end = async { runCatching { flow.toList() } }
        delay(1.seconds)
        client.endpoint.close()
        assertTrue(end.await().isFailure)
        assertFailsWith<CoapException> { flow.toList() }
        assertEquals(emptyList(), interruptions)
    }

    /** A collector's own failure is the application's, even when it looks like one of the observation. */
    @Test
    fun anExceptionOfTheCollectorIsNotRetried() = runTest {
        val fixture = StackFixture(this)
        fixture.start(Gauge())
        val client = fixture.client()
        val own = CoapException("the collector's", CoapException.Reason.TRANSMISSION_TIMEOUT)
        var wasInterrupted = false
        val flow = client.observeWithRetry(CoapRequest(CoapCode.GET, CoapUri.parse(URI))) { wasInterrupted = true }
        val thrown = assertFailsWith<CoapException> { flow.collect { throw own } }
        assertEquals(own.message, thrown.message)
        assertFalse(wasInterrupted)
        assertEquals(1, fixture.registrations.size)
    }

    @Test
    fun aPauseMustBeginAboveZero() = runTest {
        val client = StackFixture(this).client()
        val request = CoapRequest(CoapCode.GET, CoapUri.parse(URI))
        for (pause in listOf(ZERO..1.seconds, (-1).seconds..1.seconds, 2.seconds..1.seconds)) {
            assertFailsWith<IllegalArgumentException> { client.observeWithRetry(request, pause) }
        }
    }

    /** A server on [transport] that observes while [isThere], and resets every request otherwise. */
    private fun StackFixture.resetting(transport: InMemoryTransport, isThere: () -> Boolean) {
        test.backgroundScope.launch {
            while (true) {
                val event = transport.receive() as DatagramEvent.Received
                val request = UdpMessageCodec.decode(event.datagram)
                if (!request.isRequest) continue
                val answer = if (!isThere()) {
                    CoapMessage.empty(CoapMessageType.RST, request.messageId)
                } else {
                    CoapMessage.response(request, CoapCode.CONTENT) {
                        type = CoapMessageType.ACK
                        messageId = request.messageId
                        options { observe(1) }
                        payload("there")
                    }
                }
                transport.send(event.from, UdpMessageCodec.encode(answer))
            }
        }
    }

    /** A client that has no keys for anybody. */
    private object NoKeys : SimpleClientSecurity {
        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest? = throw MessageSecurityException("No context")
    }

    private companion object {
        val SERVER = Endpoint.Udp("192.0.2.7", 5683)
        const val URI = "coap://192.0.2.7/gauge"
    }
}
