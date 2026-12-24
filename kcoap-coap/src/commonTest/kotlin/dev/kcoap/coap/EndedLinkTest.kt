package dev.kcoap.coap

import dev.kcoap.coap.codec.ReliableMessageCodec
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.Signal
import dev.kcoap.testkit.InMemoryByteStream
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Connection
import dev.kcoap.transport.ConnectionListener
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import dev.kcoap.transport.SessionEndReason
import dev.kcoap.transport.SessionId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

/**
 * Registrations whose link ends before they are done (RFC 8323 §7.4, RFC 7252 §9.1.1). Nothing would ever remove such
 * an observer but a change of its resource, and each new connection is a new peer, so clients that come and go would
 * fill the lists of a resource that seldom changes.
 */
class EndedLinkTest {
    /** Answers once [gate] opens, with a body of two blocks. */
    private class Gated : ObservableResource("r") {
        val gate = CompletableDeferred<Unit>()
        var runs = 0

        override suspend fun handleGet(context: RequestContext): CoapResponse {
            runs++
            gate.await()
            return CoapResponse.content(ByteArray(1500))
        }
    }

    private val config = CoapServerConfig(qBlock = QBlockServerConfig(isEnabled = true))
    private val session = Endpoint.Secure(SessionId(7), 1, Endpoint.Udp("127.0.0.1", 9), PeerIdentity.PreSharedKey(byteArrayOf(1)))

    private fun registration(qBlock: Boolean) = CoapMessage.request(CoapCode.GET) {
        messageId = 1
        token = byteArrayOf(1)
        options {
            observe(0)
            uriPath("r")
            if (qBlock) qBlock2(BlockOption(0, true, BlockOption.sizeExponentFor(1024)))
        }
    }

    private fun encoded(vararg messages: CoapMessage): ByteArray =
        messages.map { ReliableMessageCodec.Tcp.encode(it) }.reduce(ByteArray::plus)

    private suspend fun ReliableFixture.connect(): InMemoryByteStream =
        connections.connector.connect(Endpoint.Tcp("127.0.0.1", 5683)) as InMemoryByteStream

    /** No observer is left, whoever counts, and a change of the resource runs its handler for nobody. */
    private suspend fun assertNotRegistered(server: CoapServer, resource: Gated, events: List<EndpointEvent>) {
        assertEquals(1, resource.runs, "the registration was handled")
        assertEquals(0, server.stats().observers)
        assertEquals(0, resource.observerCount)
        assertEquals(emptyList(), events.filter { it is EndpointEvent.ObserverAdded || it is EndpointEvent.ObserverRemoved })
        resource.notifyObservers()
        delay(1.seconds)
        assertEquals(1, resource.runs)
    }

    @Test
    fun rfc8323Section7_4AConnectionThatClosesDuringTheHandlerRegistersNobody() = runTest {
        for (qBlock in listOf(false, true)) {
            val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
            val resource = Gated()
            val server = fixture.server(config = config) { add(resource) }
            val client = fixture.connect()
            client.write(encoded(Signal.Csm(null, true).toMessage(), registration(qBlock)))
            runCurrent()
            assertEquals(1, resource.runs)
            client.close()
            runCurrent()
            assertEquals(0, server.endpoint.stats().connections)
            resource.gate.complete(Unit)
            runCurrent()
            assertNotRegistered(server, resource, fixture.events)
        }
    }

    /** The Abort behind the request ends the connection before the handler's coroutine gets its turn. */
    @Test
    fun rfc8323Section7_4AConnectionThatClosesBeforeTheHandlerStartsRegistersNobody() = runTest {
        for (qBlock in listOf(false, true)) {
            val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
            val resource = Gated()
            resource.gate.complete(Unit)
            val server = fixture.server(config = config) { add(resource) }
            val client = fixture.connect()
            client.write(encoded(Signal.Csm(null, true).toMessage(), registration(qBlock), Signal.Abort(null, "gone").toMessage()))
            runCurrent()
            assertNotRegistered(server, resource, fixture.events)
        }
    }

    @Test
    fun rfc7252Section9_1_1ASessionThatEndsDuringTheHandlerRegistersNobody() = runTest {
        for (qBlock in listOf(false, true)) {
            val fixture = StackFixture(this)
            val resource = Gated()
            val server = fixture.server(config) { add(resource) }
            val transport = server.endpoint.transport as InMemoryTransport
            transport.inject(DatagramEvent.Received(session, UdpMessageCodec.encode(registration(qBlock))))
            runCurrent()
            assertEquals(1, resource.runs)
            transport.inject(DatagramEvent.SessionEnded(session, SessionEndReason.CLOSED_BY_PEER))
            runCurrent()
            resource.gate.complete(Unit)
            runCurrent()
            assertNotRegistered(server, resource, fixture.events)
        }
    }

    /** The receive loop takes the end of the session before the handler's coroutine gets its turn. */
    @Test
    fun rfc7252Section9_1_1ASessionThatEndsBeforeTheHandlerStartsRegistersNobody() = runTest {
        for (qBlock in listOf(false, true)) {
            val fixture = StackFixture(this)
            val resource = Gated()
            resource.gate.complete(Unit)
            val server = fixture.server(config) { add(resource) }
            val transport = server.endpoint.transport as InMemoryTransport
            transport.inject(DatagramEvent.Received(session, UdpMessageCodec.encode(registration(qBlock))))
            transport.inject(DatagramEvent.SessionEnded(session, SessionEndReason.CLOSED_BY_PEER))
            runCurrent()
            assertNotRegistered(server, resource, fixture.events)
        }
    }

    /**
     * A client that lost its connection comes back from the same port with the same token, and its new registration is
     * answered before the old one: that one must neither replace the observer nor take it along.
     */
    @Test
    fun rfc8323Section7_4ALateRegistrationOfAnEndedConnectionLeavesTheNextConnectionItsObserver() = runTest {
        val fixture = ReliableFixture(this, chunkSize = Int.MAX_VALUE)
        val inner = fixture.listen()
        val listener = object : ConnectionListener by inner {
            override suspend fun accept(): Connection? = inner.accept()?.let { SameAddress(it as InMemoryByteStream) }
        }
        val first = CompletableDeferred<Unit>()
        var runs = 0
        val resource = object : ObservableResource("r") {
            override suspend fun handleGet(context: RequestContext): CoapResponse {
                if (++runs == 1) first.await()
                return CoapResponse.content("$runs")
            }
        }
        val server = CoapServer(listOf(listener), backgroundScope, endpointConfig = fixture.endpointConfig()) { add(resource) }
        val lost = fixture.connect()
        lost.write(encoded(Signal.Csm(null, true).toMessage(), registration(qBlock = false)))
        runCurrent()
        lost.close()
        runCurrent()
        fixture.connect().write(encoded(Signal.Csm(null, true).toMessage(), registration(qBlock = false)))
        runCurrent()
        assertEquals(1, server.stats().observers)

        first.complete(Unit)
        runCurrent()
        assertEquals(1, server.stats().observers)
        assertEquals(emptyList(), fixture.events.filterIsInstance<EndpointEvent.ObserverRemoved>())
        resource.notifyObservers()
        runCurrent()
        assertEquals(3, runs)
        assertEquals("3", fixture.sent(CoapCode.CONTENT).last().payload.decodeToString())
    }

    /** An accepted side whose client always has the same address. */
    private class SameAddress(inner: InMemoryByteStream) : ByteStreamConnection by inner {
        override val remote: Endpoint = Endpoint.Tcp("127.0.0.1", 40_999)
    }

    /** The end of one session says nothing about another one. */
    @Test
    fun theEndOfAnotherSessionLeavesARegistrationAlone() = runTest {
        val fixture = StackFixture(this)
        val resource = Gated()
        val server = fixture.server(config) { add(resource) }
        val transport = server.endpoint.transport as InMemoryTransport
        val other = Endpoint.Secure(SessionId(8), 1, session.via, session.identity)
        for (peer in listOf(session, other)) {
            transport.inject(DatagramEvent.Received(peer, UdpMessageCodec.encode(registration(qBlock = false))))
        }
        runCurrent()
        transport.inject(DatagramEvent.SessionEnded(other, SessionEndReason.CLOSED_BY_PEER))
        runCurrent()
        resource.gate.complete(Unit)
        runCurrent()
        assertEquals(2, resource.runs)
        assertEquals(1, server.stats().observers)
    }
}
