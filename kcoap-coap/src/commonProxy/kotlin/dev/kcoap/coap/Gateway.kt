package dev.kcoap.coap

import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ForwardProxy
import dev.kcoap.coap.server.ForwardProxyConfig
import dev.kcoap.coap.server.ProxyTargets
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.MessageInterceptor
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
        /** Starts one on [network] that forwards to the server at [target], a `coap` URI, and to nothing else. */
        suspend fun start(
            scope: CoroutineScope,
            network: InMemoryNetwork,
            clock: TimeSource,
            target: String,
            configure: ForwardProxyConfig.Builder.() -> Unit = {},
        ): Gateway {
            val serverSide = mutableListOf<CoapMessage>()
            val clientSide = mutableListOf<CoapMessage>()
            val transport = network.attach()
            val uri = CoapUri.parse("coap://${transport.localEndpoint.host}:${transport.localEndpoint.port}")
            val upstream = CoapEndpoint(scope, config(clock, serverSide, seed = 21), network.attach())
            val config = ForwardProxyConfig(configure)
            val proxy = ForwardProxy(listOf(uri), ProxyTargets { server(target) }, upstream, config)
            val endpoint = CoapEndpoint(scope, config(clock, clientSide, seed = 22), transport)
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
