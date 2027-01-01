package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.ReopeningTransport
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.ZERO
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeoutOrNull

/** An endpoint whose socket is taken away goes on with the next one ([ReopeningTransport]). */
class ReopeningTransportTest {
    private class Gauge(var value: Int = 0) : ObservableResource("gauge") {
        override suspend fun handleGet(context: RequestContext): CoapResponse =
            CoapResponse.content("$value").withOptions { maxAge(3600) }

        fun change(newValue: Int) {
            value = newValue
            notifyObservers()
        }
    }

    /** Opens sockets on the network of a test, as far as the test lets it, and remembers them and when it was asked. */
    private inner class Sockets(private val fixture: StackFixture, private val address: Endpoint.Udp? = null) {
        val opened = mutableListOf<InMemoryTransport>()
        val asked = mutableListOf<Duration>()
        var canOpen = true
        var size = 1152

        suspend fun open(): DatagramTransport {
            asked += fixture.now
            check(canOpen) { "No network" }
            return fixture.network.attach(address, size).also { opened += it }
        }

        suspend fun transport() = ReopeningTransport.open(fixture.loggerFactory) { open() }

        /** Takes the socket away, as the system does: whoever reads from it or writes to it gets an exception. */
        suspend fun take() = opened.last().close()
    }

    @Test
    fun aClientGoesOnFromAnotherSocket() = runTest {
        val fixture = StackFixture(this)
        val gauge = Gauge()
        val server = fixture.server { add(gauge) }
        val sockets = Sockets(fixture)
        val client = CoapClient(CoapEndpoint(sockets.transport(), backgroundScope, fixture.endpointConfig()))
        val received = mutableListOf<String>()
        val job = launch { client.observe(fixture.uri(server, "/gauge")).collect { received += it.payloadAsText() } }
        delay(1.seconds)
        gauge.value = 1
        sockets.take()
        delay(1.seconds)
        assertEquals(2, sockets.opened.size)
        assertEquals(listOf("0", "1"), received, "the observation registered again at once")
        gauge.change(2)
        delay(1.seconds)
        assertEquals(listOf("0", "1", "2"), received)
        assertEquals("2", client.get(fixture.uri(server, "/gauge")).payloadAsText())
        assertFalse(client.endpoint.isClosed)
        job.cancel()
    }

    /** A request that waits for its answer when the socket goes is sent again from the next one (RFC 7252 §4.2). */
    @Test
    fun aRequestUnderWayIsSentAgain() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server { resource("slow") { get { CoapResponse.content("done") } } }
        val sockets = Sockets(fixture)
        val client = CoapClient(CoapEndpoint(sockets.transport(), backgroundScope, fixture.endpointConfig()))
        fixture.network.filter = { it.from != fixture.address(server.endpoint) || sockets.opened.size > 1 }
        val answer = async { client.get(fixture.uri(server, "/slow")) }
        delay(1.seconds)
        sockets.take()
        assertEquals("done", answer.await().payloadAsText())
        assertEquals(2, fixture.traffic.filter { it.message?.isRequest == true }.map { it.from }.distinct().size)
    }

    /** The port is free again before the next socket takes it, and the clients find the server where it was. */
    @Test
    fun aServerKeepsItsPort() = runTest {
        val fixture = StackFixture(this)
        val gauge = Gauge()
        val sockets = Sockets(fixture, Endpoint.Udp("192.0.2.7", 5683))
        CoapServer(CoapEndpoint(sockets.transport(), backgroundScope, fixture.endpointConfig())) { add(gauge) }
        val received = mutableListOf<String>()
        val client = fixture.client()
        val job = launch { client.observe("coap://192.0.2.7/gauge").collect { received += it.payloadAsText() } }
        delay(1.seconds)
        sockets.take()
        delay(1.seconds)
        gauge.change(1)
        delay(1.seconds)
        assertEquals(listOf("0", "1"), received)
        assertEquals(2, sockets.opened.size)
        job.cancel()
    }

    @Test
    fun itTriesUntilOneOpens() = runTest {
        val fixture = StackFixture(this)
        val sockets = Sockets(fixture)
        val transport = sockets.transport()
        sockets.canOpen = false
        sockets.take()
        val event = async { transport.receive() }
        delay(10.minutes)
        // At once, and then after 1, 2, 4, 8, 16, 32 and 60 seconds.
        val seconds = sockets.asked.take(10).map { it.inWholeSeconds.toInt() }
        assertEquals(listOf(0, 0, 1, 3, 7, 15, 31, 63, 123, 183), seconds)
        assertFailsWith<IllegalStateException> { transport.send(Endpoint.Udp("192.0.2.7", 5683), byteArrayOf(1)) }
        sockets.canOpen = true
        assertEquals<DatagramEvent>(DatagramEvent.LocalAddressChanged, event.await())
        assertTrue(fixture.now < 11.minutes)

        val last = sockets.opened.last()
        fixture.transport().send(last.localEndpoint, byteArrayOf(7))
        assertContentEquals(byteArrayOf(7), assertIs<DatagramEvent.Received>(transport.receive()).datagram)
        // It works, so the next failure is a new one.
        val asked = sockets.asked.size
        sockets.take()
        assertEquals<DatagramEvent>(DatagramEvent.LocalAddressChanged, transport.receive())
        assertEquals(fixture.now, sockets.asked[asked])
        transport.close()
        assertTrue(sockets.opened.all { it.isClosed })
    }

    /** Sockets that open and fail at once again are not opened in a loop without a pause. */
    @Test
    fun aSocketThatFailsAtOnceIsNotOpenedAgainAtOnce() = runTest {
        val fixture = StackFixture(this)
        var count = 0
        val transport = ReopeningTransport.open(fixture.loggerFactory) {
            count++
            object : DatagramTransport {
                override val maxDatagramSize: Int = 1152
                override suspend fun send(to: Endpoint, datagram: ByteArray) = Unit
                override suspend fun receive(): DatagramEvent = error("Broken")
                override suspend fun close() = error("Broken too")
            }
        }
        val client = CoapClient(CoapEndpoint(transport, backgroundScope, fixture.endpointConfig()))
        launch { runCatching { client.get("coap://192.0.2.7/x") } }
        delay(1.hours)
        assertTrue(count in 60..70, "$count")
        assertFalse(client.endpoint.isClosed)
        assertFailsWith<IllegalStateException> { transport.close() }
    }

    @Test
    fun closingEndsAnOpeningUnderWay() = runTest {
        val fixture = StackFixture(this)
        val sockets = Sockets(fixture)
        var wasCancelled = false
        val transport = ReopeningTransport.open(fixture.loggerFactory) {
            if (sockets.opened.isNotEmpty()) {
                try {
                    awaitCancellation()
                } catch (e: CancellationException) {
                    wasCancelled = true
                    throw e
                }
            }
            sockets.open()
        }
        sockets.take()
        val end = async { runCatching { transport.receive() } }
        delay(5.seconds)
        transport.close()
        assertIs<IllegalStateException>(end.await().exceptionOrNull())
        assertTrue(wasCancelled)
        assertEquals(1, sockets.opened.size)
        transport.close()
        assertTrue(runCatching { transport.receive() }.isFailure, "and it stays closed")
        assertEquals(1, sockets.opened.size)
    }

    @Test
    fun anEndpointClosesWhileThereIsNoSocket() = runTest {
        val fixture = StackFixture(this)
        val sockets = Sockets(fixture)
        val endpoint = CoapEndpoint(sockets.transport(), backgroundScope, fixture.endpointConfig())
        endpoint.attach()
        sockets.canOpen = false
        sockets.take()
        delay(10.seconds)
        assertEquals(Unit, withTimeoutOrNull(1.seconds) { endpoint.close() })
        val asked = sockets.asked.size
        delay(1.hours)
        assertEquals(asked, sockets.asked.size)
    }

    /** What the endpoint made for the first socket, block sizes above all, must fit through each later one. */
    @Test
    fun aSocketForSmallerDatagramsIsNoReplacement() = runTest {
        val fixture = StackFixture(this)
        val sockets = Sockets(fixture)
        val transport = sockets.transport()
        assertEquals(1152, transport.maxDatagramSize)
        sockets.size = 1500
        sockets.take()
        assertEquals<DatagramEvent>(DatagramEvent.LocalAddressChanged, transport.receive())
        sockets.size = 576
        sockets.take()
        assertFailsWith<IllegalStateException> { transport.receive() }
        assertTrue(sockets.opened.all { it.isClosed })
    }

    @Test
    fun theFirstOneMustOpen() = runTest {
        val sockets = Sockets(StackFixture(this))
        sockets.canOpen = false
        assertFailsWith<IllegalStateException> { sockets.transport() }
        assertEquals(listOf(ZERO), sockets.asked)
    }
}
