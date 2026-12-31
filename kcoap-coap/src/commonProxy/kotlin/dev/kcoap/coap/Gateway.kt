package dev.kcoap.coap

import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ForwardProxy
import dev.kcoap.coap.server.ForwardProxyConfig
import dev.kcoap.coap.server.ProxyTargets
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.testkit.InMemoryLink
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.time.TimeSource
import kotlinx.coroutines.CoroutineScope

/**
 * kcoap's own [ForwardProxy] in front of one server on an in-memory network, for the tests of modules above kcoap-coap:
 * what end-to-end security has to get through, and what somebody at that place sees.
 */
internal class Gateway private constructor(
    /** What clients set as their proxy. */
    val uri: CoapUri,
    val server: CoapServer,
    /** The messages between the proxy and the server behind it, in order. */
    val serverSide: List<CoapMessage>,
    /** The messages between the clients and the proxy, in order. */
    val clientSide: List<CoapMessage>,
) {
    companion object {
        /**
         * Starts one on [network] that forwards to the server at [target], a `coap` URI, to [others] and to nothing else.
         * Its clients are on [network] too, or on [front], connections as a browser has them.
         */
        suspend fun start(
            scope: CoroutineScope,
            network: InMemoryNetwork,
            clock: TimeSource,
            target: String,
            front: InMemoryLink.Connections? = null,
            others: List<String> = emptyList(),
            configure: ForwardProxyConfig.Builder.() -> Unit = {},
        ): Gateway {
            val serverSide = mutableListOf<CoapMessage>()
            val clientSide = mutableListOf<CoapMessage>()
            val transport = if (front == null) network.attach() else null
            val side = front?.server()
            val uri = CoapUri.parse(
                transport?.localEndpoint?.let { "coap://${it.host}:${it.port}" } ?: checkNotNull(front).uri,
            )
            val upstream = CoapEndpoint(scope, config(clock, serverSide, seed = 21), network.attach())
            val config = ForwardProxyConfig(configure)
            val targets = ProxyTargets { (others + target).forEach { server(it) } }
            val proxy = ForwardProxy(listOf(uri), targets, upstream, config)
            val endpoint = CoapEndpoint(
                scope, config(clock, clientSide, seed = 22), transport, side?.connectors.orEmpty(),
                side?.listeners.orEmpty(),
            )
            return Gateway(uri, CoapServer(endpoint, CoapServerConfig(proxy = proxy)) {}, serverSide, clientSide)
        }

        private fun config(clock: TimeSource, seen: MutableList<CoapMessage>, seed: Int) = CoapEndpointConfig {
            timeSource = clock
            random = Random(seed)
            interceptors = listOf(
                object : MessageInterceptor {
                    override fun onSend(to: Endpoint, message: CoapMessage) = message.also { seen += it }
                    override fun onReceive(from: Endpoint, message: CoapMessage) = message.also { seen += it }
                },
            )
        }
    }
}
