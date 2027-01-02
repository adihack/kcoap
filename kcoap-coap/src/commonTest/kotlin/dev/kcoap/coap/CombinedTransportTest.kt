package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.EndpointResolver
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.CombinedTransport
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.ReopeningTransport
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import dev.kcoap.transport.SessionEndReason
import dev.kcoap.transport.SessionId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeoutOrNull

/** One endpoint on several links ([CombinedTransport]). */
class CombinedTransportTest {
    private class Links(val udp: InMemoryTransport, val ble: OpaqueLink, val usb: OpaqueLink) {
        fun combined(fixture: StackFixture) =
            CombinedTransport(udp, mapOf("ble" to ble, "usb" to usb), fixture.loggerFactory)

        val all get() = listOf(udp, ble.transport, usb.transport)
    }

    private suspend fun links(fixture: StackFixture) =
        Links(fixture.transport(), OpaqueLink(fixture.transport(), "ble"), OpaqueLink(fixture.transport(), "usb"))

    private fun uri(transport: InMemoryTransport, path: String) =
        "coap://127.0.0.1:${transport.localEndpoint.port}$path"

    @Test
    fun oneServerAnswersOnEachOfItsLinks() = runTest {
        val fixture = StackFixture(this)
        val links = links(fixture)
        val peers = mutableListOf<Endpoint>()
        CoapServer(CoapEndpoint(links.combined(fixture), backgroundScope, fixture.endpointConfig())) {
            resource("who") {
                get {
                    peers += peer
                    CoapResponse.content("$peer")
                }
            }
        }
        val clients = List(3) { fixture.client() }
        val answers = clients.zip(links.all).map { (client, transport) ->
            client.get(uri(transport, "/who")).payloadAsText()
        }
        val addresses = clients.map { fixture.address(it.endpoint) }
        assertEquals(listOf(addresses[0], links.ble.peer(addresses[1]), links.usb.peer(addresses[2])), peers)
        assertEquals(peers.map { "$it" }, answers)
        for ((address, transport) in addresses.zip(links.all)) {
            val sent = fixture.traffic.filter { it.to == address }.map { it.from }
            assertEquals(listOf<Endpoint>(transport.localEndpoint), sent, "the answer came over the same link")
        }
    }

    @Test
    fun oneClientReachesPeersOnEachLink() = runTest {
        val fixture = StackFixture(this)
        val links = links(fixture)
        val servers = List(3) { index ->
            fixture.server { resource("name") { get { CoapResponse.content("$index") } } }
        }
        val addresses = servers.map { fixture.address(it.endpoint) }
        val peers = listOf(
            addresses[0], links.ble.peer(addresses[1]), links.usb.peer(addresses[2]), Endpoint.Opaque("lora", "1"),
        )
        val config = CoapClientConfig { resolver = EndpointResolver { peers[it.host.removePrefix("device-").toInt()] } }
        val endpoint = CoapEndpoint(links.combined(fixture), backgroundScope, fixture.endpointConfig())
        val client = CoapClient(endpoint, config)
        for (index in 0..2) assertEquals("$index", client.get("coap://device-$index/name").payloadAsText())
        val failure = assertFailsWith<CoapException> { client.get("coap://device-3/name") }
        assertEquals(CoapException.Reason.TRANSPORT_FAILED, failure.reason)
        assertTrue("lora" in failure.message!!, failure.message)
        assertEquals("0", client.get("coap://device-0/name").payloadAsText(), "the endpoint goes on")
    }

    /** A transport that names a peer of another one would have the answers go there, or pass for that peer. */
    @Test
    fun aTransportSpeaksOnlyForItsOwnPeers() = runTest {
        val fixture = StackFixture(this)
        val links = links(fixture)
        val combined = links.combined(fixture)
        val own = Endpoint.Opaque("ble", "1")
        val session = Endpoint.Secure(SessionId(1), 0, own, PeerIdentity.None)
        for (other in listOf(Endpoint.Opaque("usb", "1"), Endpoint.Opaque("lora", "1"), session)) {
            links.ble.transport.inject(DatagramEvent.Received(other, byteArrayOf(1)))
            links.ble.transport.inject(DatagramEvent.SessionEnded(other, SessionEndReason.CLOSED_BY_PEER))
        }
        links.udp.inject(DatagramEvent.Received(own, byteArrayOf(2)))
        runCurrent()
        assertEquals(null, withTimeoutOrNull(1.seconds) { combined.receive() })
        links.ble.transport.inject(DatagramEvent.Received(own, byteArrayOf(3)))
        assertEquals(own, assertIs<DatagramEvent.Received>(combined.receive()).from)
        links.ble.disconnect(own)
        assertEquals(own, assertIs<DatagramEvent.SessionEnded>(combined.receive()).endpoint)
        links.udp.inject(DatagramEvent.LocalAddressChanged)
        assertSame(DatagramEvent.LocalAddressChanged, combined.receive())
        for (peer in listOf(session, Endpoint.Tcp("127.0.0.1", 1), Endpoint.Opaque("lora", "1"))) {
            assertFailsWith<IllegalArgumentException> { combined.send(peer, byteArrayOf(1)) }
        }
        combined.close()
    }

    /** What arrives while nobody waits, or as somebody stops waiting, is there for the next call. */
    @Test
    fun noDatagramIsLostBetweenTwoCalls() = runTest {
        val fixture = StackFixture(this)
        val links = links(fixture)
        val combined = links.combined(fixture)
        val received = mutableListOf<Int>()
        fun take(event: DatagramEvent) {
            received += assertIs<DatagramEvent.Received>(event).datagram[0].toInt()
        }
        repeat(50) { index ->
            val link = if (index % 2 == 0) links.ble else links.usb
            val waiting = async { combined.receive() }
            if (index % 3 == 0) {
                runCurrent()
                // It may have one of those already that came after an earlier call was cancelled.
                if (waiting.isCompleted) take(waiting.await()) else waiting.cancel()
            }
            val peer = link.peer(links.udp.localEndpoint)
            link.transport.inject(DatagramEvent.Received(peer, byteArrayOf(index.toByte())))
            if (index % 3 != 0) take(waiting.await())
        }
        while (received.size < 50) take(combined.receive())
        assertEquals((0 until 50).toList(), received.sorted())
        combined.close()
    }

    @Test
    fun aMessageMayBeAsLargeAsTheLinkOfItsPeerTakes() = runTest {
        val fixture = StackFixture(this)
        val links = Links(
            fixture.transport(1152),
            OpaqueLink(fixture.transport(200), "ble"),
            OpaqueLink(fixture.transport(600), "usb"),
        )
        val combined = links.combined(fixture)
        assertEquals(200, combined.maxDatagramSize, "what each of them takes")
        links.ble.sizes[Endpoint.Opaque("ble", "1")] = 100
        val peers = listOf("ble" to "1", "ble" to "2", "usb" to "1", "lora" to "1")
            .map { (link, address) -> Endpoint.Opaque(link, address) }
        assertEquals(listOf(100, 200, 600, 200), peers.map { combined.maxDatagramSize(it) })
        assertEquals(1152, combined.maxDatagramSize(links.udp.localEndpoint))

        CoapServer(CoapEndpoint(combined, backgroundScope, fixture.endpointConfig())) {
            resource("file") { get { CoapResponse.content(ByteArray(2000)) } }
        }
        val largest = links.all.map { transport ->
            assertEquals(2000, fixture.client().get(uri(transport, "/file")).payloadSize)
            fixture.traffic.filter { it.from == transport.localEndpoint }.maxOf { it.message!!.payloadSize }
        }
        assertEquals(listOf(1024, 128, 512), largest)
    }

    /** As with one transport: an endpoint that cannot hear a part of its peers any more says so, and does not look alive. */
    @Test
    fun theFailureOfOneClosesTheEndpointAndTheOthers() = runTest {
        val fixture = StackFixture(this)
        val links = links(fixture)
        val endpoint = CoapEndpoint(links.combined(fixture), backgroundScope, fixture.endpointConfig())
        val server = CoapServer(endpoint) { resource("x") { get { CoapResponse.content("x") } } }
        runCurrent()
        assertFalse(server.endpoint.isClosed)
        links.usb.close()
        runCurrent()
        assertTrue(server.endpoint.isClosed)
        assertEquals(CoapException.Reason.TRANSPORT_FAILED, server.endpoint.closeCause?.reason)
        assertTrue(links.all.all { it.isClosed })
    }

    @Test
    fun aLinkThatReopensGoesOnAloneAmongTheOthers() = runTest {
        val fixture = StackFixture(this)
        val links = links(fixture)
        val opened = mutableListOf<InMemoryTransport>()
        val usb = ReopeningTransport.open(fixture.loggerFactory) {
            OpaqueLink(fixture.transport().also { opened += it }, "usb")
        }
        val combined = CombinedTransport(links.udp, mapOf("usb" to usb), fixture.loggerFactory)
        CoapServer(CoapEndpoint(combined, backgroundScope, fixture.endpointConfig())) {
            resource("x") { get { CoapResponse.content("x") } }
        }
        val client = fixture.client()
        assertEquals("x", client.get(uri(opened[0], "/x")).payloadAsText())
        opened[0].close()
        delay(1.seconds)
        assertEquals("x", client.get(uri(links.udp, "/x")).payloadAsText())
        assertEquals("x", client.get(uri(opened[1], "/x")).payloadAsText())
    }

    @Test
    fun itClosesAllItsTransportsWhateverHappens() = runTest {
        val fixture = StackFixture(this)
        val links = links(fixture)
        val broken = object : DatagramTransport by links.ble {
            override suspend fun close() {
                links.ble.close()
                error("the radio is off already")
            }
        }
        val combined = CombinedTransport(links.udp, mapOf("ble" to broken, "usb" to links.usb), fixture.loggerFactory)
        val waiting = async { runCatching { combined.receive() } }
        runCurrent()
        assertEquals("the radio is off already", assertFailsWith<IllegalStateException> { combined.close() }.message)
        assertTrue(links.all.all { it.isClosed })
        assertTrue(waiting.await().isFailure)
        assertFailsWith<Exception> { combined.receive() }
        assertFailsWith<Exception> { combined.send(links.udp.localEndpoint, byteArrayOf(1)) }

        val unused = links(fixture).combined(fixture)
        unused.close()
        unused.close()
        assertFailsWith<Exception> { unused.receive() }
    }

    @Test
    fun itNeedsTransportsAndEachOfThemOnce() = runTest {
        val fixture = StackFixture(this)
        val links = links(fixture)
        assertFailsWith<IllegalArgumentException> { CombinedTransport() }
        assertFailsWith<IllegalArgumentException> { CombinedTransport(links.udp, mapOf("ble" to links.udp)) }
        val name = "CombinedTransport(udp=${links.udp}, ble=OpaqueLink(ble), usb=OpaqueLink(usb))"
        assertEquals(name, "${links.combined(fixture)}")
    }

    /** The end of a peer on one link says nothing about the others, whatever their addresses. */
    @Test
    fun aPeerThatLeavesOneLinkStaysOnTheOther() = runTest {
        val fixture = StackFixture(this)
        val links = links(fixture)
        CoapServer(CoapEndpoint(links.combined(fixture), backgroundScope, fixture.endpointConfig())) {
            resource("x") {
                get {
                    delay(1.seconds)
                    CoapResponse.content("x")
                }
            }
        }
        val request = UdpMessageCodec.encode(
            CoapMessage.request(CoapCode.GET) {
                messageId = 1
                options { uriPath("x") }
            },
        )
        val device = fixture.transport()
        for (link in listOf(links.ble, links.usb)) device.send(link.transport.localEndpoint, request)
        runCurrent()
        links.ble.disconnect(links.ble.peer(device.localEndpoint))
        delay(2.seconds)
        val answers = fixture.traffic.filter { it.to == device.localEndpoint }
        assertEquals(listOf<Endpoint>(links.usb.transport.localEndpoint), answers.map { it.from })
        assertEquals(1, fixture.events.count { it is EndpointEvent.SessionEnded })
    }
}
