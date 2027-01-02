package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.EndpointResolver
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.SessionEndReason
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

/**
 * A datagram transport says that one of its peers is gone ([DatagramEvent.SessionEnded]), which is no DTLS session: what
 * there is with that peer ends, the others notice nothing, and the peer may come back at the same address.
 */
class GonePeerTest {
    private class Gauge : ObservableResource("gauge") {
        var value = 0

        override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content("$value")
    }

    private suspend fun TestScope.linkEndpoint(fixture: StackFixture): Pair<OpaqueLink, CoapEndpoint> {
        val link = OpaqueLink(fixture.transport(), "ble")
        return link to CoapEndpoint(link, backgroundScope, fixture.endpointConfig())
    }

    /** A client that reaches the host and port of a URI over [link]. */
    private fun client(link: OpaqueLink, endpoint: CoapEndpoint) = CoapClient(
        endpoint,
        CoapClientConfig {
            resolver = EndpointResolver { link.peer(EndpointResolver.Default.resolve(it) as Endpoint.Udp) }
        },
    )

    @Test
    fun aRequestToAPeerThatLeavesFailsAtOnceAndThoseToOthersGoOn() = runTest {
        val fixture = StackFixture(this)
        val (link, endpoint) = linkEndpoint(fixture)
        val client = client(link, endpoint)
        val servers = List(2) {
            fixture.server {
                resource("slow") {
                    get {
                        delay(20.seconds)
                        CoapResponse.content("done")
                    }
                }
                resource("quick") { get { CoapResponse.content("here") } }
            }
        }
        val answers = servers.map { async { runCatching { client.get(fixture.uri(it, "/slow")) to fixture.now } } }
        delay(5.seconds)
        link.disconnect(link.peer(fixture.address(servers[0].endpoint)))
        runCurrent()
        val failure = assertIs<CoapException>(answers[0].await().exceptionOrNull())
        assertEquals(5.seconds, fixture.now, "without waiting for a timeout")
        assertEquals(CoapException.Reason.SESSION_ENDED, failure.reason)
        assertTrue("link" in failure.message!!, failure.message)
        assertEquals("done", answers[1].await().getOrThrow().first.payloadAsText())
        assertEquals("here", client.get(fixture.uri(servers[0], "/quick")).payloadAsText(), "it is back")
        val event = fixture.events.filterIsInstance<EndpointEvent.SessionEnded>().single()
        assertEquals(link.peer(fixture.address(servers[0].endpoint)), event.peer)
        assertEquals(SessionEndReason.TIMEOUT, event.reason)
    }

    /**
     * Whoever waited for an answer may ask again the moment it hears that the peer is gone, also on another thread. The
     * second request is for the peer that comes back, and does not end with what there was before.
     */
    @Test
    fun aRequestSentAtOnceAfterTheEndIsNotPartOfIt() = runTest {
        val fixture = StackFixture(this)
        val (link, endpoint) = linkEndpoint(fixture)
        val client = client(link, endpoint)
        val server = fixture.server {
            resource("never") { get { awaitCancellation() } }
            resource("quick") { get { CoapResponse.content("here") } }
        }
        for (isAcknowledged in listOf(false, true)) {
            // Unconfined runs the caller inside of what fails its request, as a thread of its own may.
            val answer = async(Dispatchers.Unconfined) {
                val first = runCatching { client.get(fixture.uri(server, "/never")) }.exceptionOrNull()
                first to runCatching { client.get(fixture.uri(server, "/quick")).payloadAsText() }
            }
            if (isAcknowledged) delay(5.seconds)
            link.disconnect(link.peer(fixture.address(server.endpoint)))
            val (first, second) = answer.await()
            assertEquals(CoapException.Reason.SESSION_ENDED, assertIs<CoapException>(first).reason)
            assertEquals("here", second.getOrThrow())
        }
    }

    /** Nothing is sent again to a peer that is gone, and its place under NSTART is free for the next message. */
    @Test
    fun aMessageToAPeerThatLeavesIsNotRepeated() = runTest {
        for (isOpaque in listOf(true, false)) {
            val fixture = StackFixture(this)
            val (link, endpoint) = linkEndpoint(fixture)
            val plain = fixture.endpoint()
            val silent = fixture.transport().localEndpoint
            val client = if (isOpaque) client(link, endpoint) else CoapClient(plain)
            val requests = List(2) { async { runCatching { client.get("coap://127.0.0.1:${silent.port}/") } } }
            delay(4.seconds)
            val sent = fixture.traffic.size
            val peer = if (isOpaque) link.peer(silent) else silent
            (if (isOpaque) link.transport else plain.transport as InMemoryTransport)
                .inject(DatagramEvent.SessionEnded(peer, SessionEndReason.CLOSED_BY_PEER))
            delay(200.seconds)
            assertEquals(sent, fixture.traffic.size)
            for (request in requests) {
                val failure = assertIs<CoapException>(request.await().exceptionOrNull())
                assertEquals(CoapException.Reason.SESSION_ENDED, failure.reason)
            }
        }
    }

    @Test
    fun theObservationsOfAPeerThatLeavesEnd() = runTest {
        val fixture = StackFixture(this)
        val (link, endpoint) = linkEndpoint(fixture)
        val gauge = Gauge()
        val server = CoapServer(endpoint) { add(gauge) }
        val uri = "coap://127.0.0.1:${link.transport.localEndpoint.port}/gauge"
        val clients = List(2) { fixture.client() }
        val received = clients.map { mutableListOf<String>() }
        val jobs = clients.zip(received) { client, values ->
            launch { client.observe(uri).collect { values += it.payloadAsText() } }
        }
        delay(1.seconds)
        assertEquals(2, server.stats().observers)
        link.disconnect(link.peer(fixture.address(clients[0].endpoint)))
        delay(1.seconds)
        assertEquals(1, server.stats().observers)
        val removed = fixture.events.filterIsInstance<EndpointEvent.ObserverRemoved>().single()
        assertEquals(EndpointEvent.ObserverRemoved.Reason.SESSION_ENDED, removed.reason)
        gauge.value = 1
        gauge.notifyObservers()
        delay(1.seconds)
        assertEquals(listOf(listOf("0"), listOf("0", "1")), received)
        jobs.forEach { it.cancel() }
    }

    /** A handler that takes the body in pieces learns at once that no more comes, and the client may begin again. */
    @Test
    fun theUploadOfAPeerThatLeavesEnds() = runTest {
        for (usesQBlock in listOf(false, true)) {
            val fixture = StackFixture(this)
            val (link, endpoint) = linkEndpoint(fixture)
            val sizes = mutableListOf<Int>()
            val failures = mutableListOf<CoapException.Reason>()
            CoapServer(endpoint, CoapServerConfig(qBlock = QBlockServerConfig(isEnabled = usesQBlock))) {
                resource("upload") {
                    putStreamed(maxSize = 10_000) { body ->
                        var size = 0
                        try {
                            body.collect { size += it.size }
                        } catch (e: CoapException) {
                            failures += e.reason
                            throw e
                        }
                        sizes += size
                        CoapResponse.changed()
                    }
                }
            }
            val mode = if (usesQBlock) QBlockMode.ASSUME_SUPPORTED else QBlockMode.OFF
            val client = fixture.client(CoapClientConfig { qBlock = QBlockClientConfig(mode) })
            val uri = "coap://127.0.0.1:${link.transport.localEndpoint.port}/upload"
            val stuck = BodySource(3000) { offset, length ->
                if (offset >= 2048) awaitCancellation()
                ByteArray(length)
            }
            val first = launch { client.put(uri, stuck) { nonConfirmable() } }
            delay(5.seconds)
            assertEquals(emptyList(), failures)
            link.disconnect(link.peer(fixture.address(client.endpoint)))
            runCurrent()
            assertEquals(listOf(CoapException.Reason.BLOCKWISE_FAILED), failures, "Q-Block: $usesQBlock")
            first.cancel()
            assertEquals(CoapCode.CHANGED, client.put(uri, ByteArray(3000).asBodySource()) { nonConfirmable() }.code)
            assertEquals(listOf(3000), sizes)
        }
    }

    /**
     * A device that lost its connection and comes back at the same address may begin with the same Message ID and token.
     * What is still being worked on for it must neither answer the new request, nor acknowledge it, nor count as its
     * observation.
     */
    @Test
    fun aPeerThatComesBackGetsNothingMeantForItBefore() = runTest {
        for (wantsAnswer in listOf(true, false)) {
            val fixture = StackFixture(this)
            val (link, endpoint) = linkEndpoint(fixture)
            val first = CompletableDeferred<Unit>()
            val second = CompletableDeferred<Unit>()
            var runs = 0
            val resource = object : ObservableResource("r") {
                override suspend fun handleGet(context: RequestContext): CoapResponse {
                    val isFirst = ++runs == 1
                    (if (isFirst) first else second).await()
                    return CoapResponse.content(if (isFirst) "old" else "new")
                }
            }
            val server = CoapServer(endpoint) { add(resource) }
            val device = fixture.transport()
            fun request(block: OptionSet.Builder.() -> Unit) = UdpMessageCodec.encode(
                CoapMessage.request(CoapCode.GET) {
                    messageId = 1
                    token = byteArrayOf(1)
                    options {
                        uriPath("r")
                        block()
                    }
                },
            )
            device.send(
                link.transport.localEndpoint,
                request {
                    observe(0)
                    if (!wantsAnswer) noResponse(26)
                },
            )
            runCurrent()
            link.disconnect(link.peer(device.localEndpoint))
            runCurrent()
            device.send(link.transport.localEndpoint, request {})
            runCurrent()
            assertEquals(2, runs, "no duplicate of the first")
            first.complete(Unit)
            runCurrent()
            assertEquals(0, server.stats().observers)
            assertEquals(emptyList(), fixture.traffic.filter { it.to == device.localEndpoint })
            second.complete(Unit)
            runCurrent()
            val answer = fixture.traffic.single { it.to == device.localEndpoint }.message!!
            assertEquals("new", answer.payload.decodeToString())
            assertEquals(CoapMessageType.ACK, answer.type)
        }
    }

    /** A server hears from any number of peers of which nobody says that they are gone. */
    @Test
    fun peersThatNeverLeaveTakeNoRoom() = runTest {
        val fixture = StackFixture(this)
        val (link, endpoint) = linkEndpoint(fixture)
        val gate = CompletableDeferred<Unit>()
        CoapServer(endpoint) {
            resource("quick") { get { CoapResponse.content("x") } }
            resource("slow") {
                get {
                    gate.await()
                    CoapResponse.content("x")
                }
            }
        }
        fun send(peer: Int, path: String) = link.transport.inject(
            DatagramEvent.Received(
                Endpoint.Opaque("ble", "$peer"),
                UdpMessageCodec.encode(
                    CoapMessage.request(CoapCode.GET) {
                        messageId = peer
                        options { uriPath(path) }
                    },
                ),
            ),
        )
        repeat(100) { send(20_000 + it, "slow") }
        runCurrent()
        assertEquals(100, endpoint.datagramLinkCount(), "each with a request in progress")
        repeat(2_000) {
            send(30_000 + it, "quick")
            if (it % 10 == 0) runCurrent()
        }
        runCurrent()
        assertTrue(endpoint.datagramLinkCount() in 100..220, "${endpoint.datagramLinkCount()}")
        gate.complete(Unit)
        repeat(300) {
            send(40_000 + it, "quick")
            runCurrent()
        }
        assertTrue(endpoint.datagramLinkCount() <= 64, "${endpoint.datagramLinkCount()}")
    }

    /** Each connection of a radio agrees on its own MTU, and the blocks follow it in both directions. */
    @Test
    fun theBlocksFollowTheDatagramSizeOfEachPeer() = runTest {
        val fixture = StackFixture(this)
        val (link, endpoint) = linkEndpoint(fixture)
        val client = client(link, endpoint)
        val body = ByteArray(3000) { it.toByte() }
        val stored = mutableListOf<ByteArray>()
        val servers = List(2) {
            fixture.server {
                resource("file") {
                    put {
                        stored += payload
                        CoapResponse.changed()
                    }
                }
            }
        }
        val small = fixture.address(servers[0].endpoint)
        link.sizes[link.peer(small)] = 200
        for (server in servers) client.put(fixture.uri(server, "/file"), body)
        assertEquals(2, stored.size)
        stored.forEach { assertContentEquals(body, it) }
        val largest = servers.map { server ->
            val address = fixture.address(server.endpoint)
            fixture.traffic.filter { it.to == address }.maxOf { it.message!!.payloadSize }
        }
        assertEquals(listOf(128, 1024), largest)

        link.sizes[link.peer(small)] = 20
        val path = "/a-path-of-more-than-20-bytes"
        val failure = assertFailsWith<CoapException> { client.get(fixture.uri(servers[0], path)) }
        assertEquals(CoapException.Reason.MESSAGE_TOO_LARGE, failure.reason)
    }
}
