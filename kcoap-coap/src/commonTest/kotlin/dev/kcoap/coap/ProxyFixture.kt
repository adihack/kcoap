package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ForwardProxy
import dev.kcoap.coap.server.ForwardProxyConfig
import dev.kcoap.coap.server.ProxyPolicy
import dev.kcoap.coap.server.ProxyTargets
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.minutes
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent

/**
 * A forward proxy at [PROXY] with an endpoint at [INSIDE] in the network `10.20.0.0/16`, which is all it forwards to
 * unless a test says otherwise, and servers in there. All on one in-memory network and the test's virtual time.
 */
internal class ProxyFixture(val stack: StackFixture, val upstream: CoapEndpoint) {
    lateinit var proxy: CoapServer

    /** The requests that left the proxy, in order, each once. */
    val forwarded: List<CoapMessage>
        get() = stack.traffic.filter { it.from == INSIDE }.mapNotNull { it.message }.filter { it.isRequest }
            .distinctBy { it.messageId }

    /** The addresses that anything went to from the proxy's inner side. */
    val reached: Set<Endpoint> get() = stack.traffic.filter { it.from == INSIDE }.map { it.to }.toSet()

    suspend fun client(
        address: Endpoint.Udp? = null,
        maxDatagramSize: Int = InMemoryNetwork.DEFAULT_MAX_DATAGRAM_SIZE,
        configure: CoapClientConfig.Builder.() -> Unit = {},
    ): CoapClient {
        val transport = stack.network.attach(address, maxDatagramSize)
        val config = CoapClientConfig {
            proxy = CoapUri.parse(PROXY_URI)
            configure()
        }
        return CoapClient(CoapEndpoint(transport, stack.test.backgroundScope, stack.endpointConfig()), config)
    }

    suspend fun origin(
        address: Endpoint.Udp = ORIGIN,
        config: CoapServerConfig = CoapServerConfig(),
        endpointConfig: CoapEndpointConfig = stack.endpointConfig(),
        maxDatagramSize: Int = InMemoryNetwork.DEFAULT_MAX_DATAGRAM_SIZE,
        routes: ResourceBuilder.() -> Unit,
    ): CoapServer {
        val transport = stack.network.attach(address, maxDatagramSize)
        return CoapServer(CoapEndpoint(transport, stack.test.backgroundScope, endpointConfig), config, routes)
    }

    /** A server in the network that answers from a script. */
    suspend fun scriptedOrigin(
        address: Endpoint.Udp = ORIGIN, answer: suspend (CoapMessage) -> CoapMessage?,
    ): InMemoryTransport =
        stack.network.attach(address).also { stack.scripted(it, answer) }

    /** A client of the proxy that writes its own messages. */
    suspend fun raw(address: Endpoint.Udp? = null): Raw = Raw(stack.network.attach(address))

    inner class Raw(val transport: InMemoryTransport) {
        private var nextId = 1

        /** Sends a request as [message] makes it: a Confirmable GET, if it says nothing else. */
        suspend fun send(code: CoapCode = CoapCode.GET, message: CoapMessage.Builder.() -> Unit) {
            val request = CoapMessage.request(code) {
                type = CoapMessageType.CON
                messageId = nextId++
                token = byteArrayOf(nextId.toByte())
                message()
            }
            transport.send(PROXY, UdpMessageCodec.encode(request))
        }

        suspend fun receive(): CoapMessage =
            UdpMessageCodec.decode((transport.receive() as DatagramEvent.Received).datagram)

        /** The answer to a request, after an Empty ACK if there is one. */
        suspend fun ask(code: CoapCode = CoapCode.GET, message: CoapMessage.Builder.() -> Unit): CoapMessage {
            send(code, message)
            while (true) {
                val answer = receive()
                if (answer.type == CoapMessageType.CON) reply(CoapMessageType.ACK, answer)
                if (answer.code != CoapCode.EMPTY) return answer
            }
        }

        /** Answers [message] with an Empty one of [type]. */
        suspend fun reply(type: CoapMessageType, message: CoapMessage) {
            transport.send(PROXY, UdpMessageCodec.encode(CoapMessage.empty(type, message.messageId)))
        }
    }

    /** Nothing is left of any request. */
    fun assertIdle() {
        stack.test.runCurrent()
        val stats = proxy.stats()
        assertEquals(0, stats.proxiedExchanges, "requests being forwarded")
        assertEquals(0, stats.proxiedObservations, "observations")
        assertEquals(0, stats.observers, "observers")
    }

    companion object {
        val PROXY = Endpoint.Udp("192.0.2.1", 5683)
        const val PROXY_URI = "coap://192.0.2.1"
        val INSIDE = Endpoint.Udp("10.20.0.1", 61000)
        val ORIGIN = Endpoint.Udp("10.20.0.7", 5683)

        /** Above any time a request may take. */
        val LONG = 10.minutes
    }
}

/** A client may come from any address here, so by default nobody has to show that it receives there. */
internal suspend fun TestScope.proxied(
    policy: ProxyPolicy = ProxyTargets { network("10.20.0.0/16") },
    addresses: List<String> = listOf(ProxyFixture.PROXY_URI),
    serverConfig: (ForwardProxy) -> CoapServerConfig = { CoapServerConfig(proxy = it) },
    stack: StackFixture = StackFixture(this),
    endpointConfig: CoapEndpointConfig = stack.endpointConfig(),
    upstreamConfig: CoapEndpointConfig = endpointConfig,
    upstreamDatagramSize: Int = InMemoryNetwork.DEFAULT_MAX_DATAGRAM_SIZE,
    routes: ResourceBuilder.() -> Unit = {},
    configure: ForwardProxyConfig.Builder.() -> Unit = { verifiesClientAddresses = false },
): ProxyFixture {
    val upstream =
        CoapEndpoint(stack.network.attach(ProxyFixture.INSIDE, upstreamDatagramSize), backgroundScope, upstreamConfig)
    val fixture = ProxyFixture(stack, upstream)
    val config = ForwardProxyConfig {
        name = "gateway"
        configure()
    }
    val proxy = ForwardProxy(addresses.map(CoapUri::parse), policy, upstream, config)
    val transport = stack.network.attach(ProxyFixture.PROXY)
    fixture.proxy = CoapServer(CoapEndpoint(transport, backgroundScope, endpointConfig), serverConfig(proxy), routes)
    return fixture
}
