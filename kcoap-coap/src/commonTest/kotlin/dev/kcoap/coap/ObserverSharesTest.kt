package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * Observers (RFC 7641 §4.1) on a server with message security and a resource that is open to all: registrations
 * without a key, also from forged addresses, take no room from verified clients. A client beyond a bound gets its
 * answer without Observe, and never hears of a change.
 */
class ObserverSharesTest {
    private companion object {
        const val CAPACITY = 4
    }

    private class Gauge(name: String, override val access: AccessPolicy? = null) : ObservableResource(name) {
        private var value = 0

        override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content("$value")

        fun change() {
            value++
            notifyObservers()
        }
    }

    private class Setup(
        val fixture: StackFixture,
        val server: CoapServer,
        val client: CoapClient,
        val open: Gauge,
        val secret: Gauge,
    )

    private suspend fun TestScope.setup(config: CoapServerConfig): Setup {
        val fixture = StackFixture(this)
        val open = Gauge("open", AccessPolicy.Public)
        val secret = Gauge("secret")
        val server = fixture.server(config) {
            add(open)
            add(secret)
        }
        return Setup(fixture, server, fixture.client(CoapClientConfig { security = ClientSide() }), open, secret)
    }

    /** More registrations for the open resource than there is room for, each in a datagram from what [source] gives. */
    private suspend fun Setup.flood(source: (Int) -> Endpoint.Udp) {
        repeat(CAPACITY + 1) { index ->
            val request = CoapMessage.request(CoapCode.GET) {
                type = CoapMessageType.CON
                messageId = 0x4000 + index
                token = byteArrayOf(index.toByte())
                options {
                    uriPath("open")
                    observe(0)
                }
            }
            fixture.network.spoof(source(index), fixture.address(server.endpoint), UdpMessageCodec.encode(request))
        }
        delay(1.seconds)
        assertEquals(CAPACITY, open.observerCount, "the flood is bounded")
    }

    /** The verified client observes [gauge], which changes once: both values arrive. */
    private suspend fun TestScope.assertObserves(setup: Setup, gauge: Gauge) {
        val values = mutableListOf<String>()
        val observation = launch {
            setup.client.observe(setup.fixture.uri(setup.server, "/${gauge.name}"))
                .collect { values += it.payload.decodeToString() }
        }
        delay(1.seconds)
        gauge.change()
        delay(1.seconds)
        observation.cancel()
        assertEquals(listOf("0", "1"), values)
    }

    @Test
    fun registrationsOfStrangersLeaveVerifiedClientsTheirPlacesAtAResource() = runTest {
        val setup = setup(CoapServerConfig(security = ServerSide(), maxObserversPerResource = CAPACITY))
        setup.flood { Endpoint.Udp("10.0.0.$it", 40_000) }
        assertObserves(setup, setup.open)
    }

    @Test
    fun registrationsOfStrangersLeaveVerifiedClientsTheirPlacesAtTheServer() = runTest {
        val setup = setup(CoapServerConfig(security = ServerSide(), maxObservers = CAPACITY))
        setup.flood { Endpoint.Udp("10.0.0.$it", 40_000) }
        assertObserves(setup, setup.secret)
    }

    @Test
    fun registrationsFromTheForgedAddressOfAVerifiedClientTakeNoneOfItsPlaces() = runTest {
        val setup = setup(CoapServerConfig(security = ServerSide(), maxObserversPerPeer = CAPACITY))
        setup.flood { setup.fixture.address(setup.client.endpoint) }
        assertObserves(setup, setup.secret)
    }
}
