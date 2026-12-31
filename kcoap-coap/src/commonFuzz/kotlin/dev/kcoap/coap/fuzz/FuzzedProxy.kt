package dev.kcoap.coap.fuzz

import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.ForwardProxy
import dev.kcoap.coap.server.ForwardProxyConfig
import dev.kcoap.coap.server.ProxyTargets
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.transport.Endpoint

/**
 * A proxy at [address] that forwards to the server of a round, at [target], and to nothing else: with bounds so small
 * that a round reaches them, and checks of what it holds.
 */
internal class FuzzedProxy(
    private val world: FuzzWorld,
    endpoint: CoapEndpoint,
    private val upstream: CoapEndpoint,
    val address: Endpoint.Udp,
    private val target: Endpoint.Udp,
) {
    val uri: CoapUri = CoapUri.parse("coap://${address.host}:${address.port}")

    /**
     * Whether only those get through who receive at the address they send from, and so nobody who repeats what others
     * sent.
     */
    val verifiesClients: Boolean = world.random.nextBoolean()

    private val limits = ForwardProxyConfig {
        verifiesClientAddresses = verifiesClients
        maxExchanges = 12
        maxUnverifiedExchanges = 6
        maxExchangesPerClient = 10
        maxExchangesPerOrigin = 10
        maxObservations = 5
    }
    private val targets = ProxyTargets { server("coap://${target.host}:${target.port}") }

    private val config =
        world.serverConfig(usesQBlock = false, proxy = ForwardProxy(listOf(uri), targets, upstream, limits))
    private val server = CoapServer(endpoint, config) {}

    /** [message] with the options that make it one for the server. */
    fun addressed(message: CoapMessage): CoapMessage = message.toBuilder().apply {
        options { proxyScheme("coap").uriHost(target.host).uriPort(target.port) }
    }.build()

    fun checkBounds() {
        world.checkBounds(server)
        world.checkBounds(upstream)
        val held = server.stats()
        if (held.proxiedExchanges > limits.maxExchanges) {
            world.violation("${held.proxiedExchanges} requests in the proxy")
        }
        if (held.proxiedObservations > limits.maxObservations) {
            world.violation("${held.proxiedObservations} observations in the proxy")
        }
    }

    /**
     * Checks that nothing is left of any request once their clients are gone. Somebody on the path who [mutates]
     * messages may have ended an observation at the server, of which neither the proxy nor its clients hear any more.
     */
    fun checkEmpty(mutates: Boolean) {
        val held = server.stats()
        val isLeft = held.observers + held.proxiedObservations != 0 && !mutates
        if (isLeft || held.proxiedExchanges != 0) world.violation("the proxy still holds $held")
        world.checkEmpty("the proxy", server.endpoint)
        if (!mutates || held.proxiedObservations != upstream.stats().exchanges) {
            world.checkEmpty("the proxy's client", upstream)
        }
    }

    suspend fun close() {
        server.close()
        server.endpoint.close()
        upstream.close()
    }
}
