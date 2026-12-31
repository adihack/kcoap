package dev.kcoap.coap.server

import dev.kcoap.coap.CoapUri
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.IpLiteral

/**
 * The [ProxyPolicy] that permits the servers and networks it lists, to every client, and nothing else:
 *
 * ```
 * ProxyTargets {
 *     network("10.20.0.0/16")                                       // every device there, by its address
 *     except("10.20.0.1")                                           // but not the router
 *     server("coap://boiler.example.org", within = "10.30.0.0/16")  // one server, by its name
 * }
 * ```
 *
 * A name that is not listed is never looked up, so nobody can ask the proxy which names exist in its network. A listed
 * name never leads to a loopback or link-local address, nor out of [Builder.server]'s `within`, whatever DNS says.
 *
 * **List what clients need, not the whole network.** Each host in a listed network can be reached on the listed
 * ports, also routers, other gateways and **the proxy's own host by its address there**, whose services may trust
 * their own network. Take those out with [Builder.except]. The network's own address and, for IPv4, its broadcast
 * address are never permitted, but those of smaller networks inside it are not known here.
 *
 * Everybody who reaches the proxy may use it for these targets. To tell clients apart, see [ProxyPolicy].
 */
public class ProxyTargets private constructor(builder: Builder) : ProxyPolicy {
    internal class Server(val host: String, val port: Int, val within: IpNetwork?)

    internal class Network(val addresses: IpNetwork, val ports: IntRange)

    private val servers: List<Server> = builder.servers.toList()
    private val networks: List<Network> = builder.networks.toList()
    private val exceptions: List<IpNetwork> = builder.exceptions.toList()

    /** Whether a name is listed, which takes a resolver that looks names up. */
    internal val hasNames: Boolean = servers.any { addressOf(it.host) == null }

    override suspend fun permitsTarget(request: ProxyRequest): Boolean {
        val target = request.target
        if (target.scheme != CoapScheme.COAP) return false
        val address = addressOf(target.host) ?: return serverOf(target) != null
        return permits(address, target)
    }

    override suspend fun permitsAddress(request: ProxyRequest, address: Endpoint.Udp): Boolean {
        val target = request.target
        val bytes = addressOf(address.host) ?: return false
        if (addressOf(target.host) != null) {
            // An address is not looked up, so a resolver that makes another one of it is not what was permitted.
            return address == Endpoint.Udp(target.host, target.port) && permits(bytes, target)
        }
        val server = serverOf(target) ?: return false
        if (isExcepted(bytes) || ProxyAddressRules.isHostOrLink(bytes)) return false
        return server.within == null || bytes in server.within
    }

    /** Whether [target], which is written as [address], is permitted. */
    private fun permits(address: ByteArray, target: CoapUri): Boolean {
        if (isExcepted(address)) return false
        if (serverOf(target) != null) return true
        if (ProxyAddressRules.isHostOrLink(address)) return false
        return networks.any {
            target.port in it.ports && address in it.addresses && !it.addresses.isItselfOrBroadcast(address)
        }
    }

    private fun isExcepted(address: ByteArray) = exceptions.any { address in it }

    private fun serverOf(target: CoapUri): Server? {
        val host = normalized(target.host)
        return servers.firstOrNull { it.port == target.port && it.host == host }
    }

    override fun toString(): String =
        "ProxyTargets(${servers.size} servers, ${networks.size} networks, ${exceptions.size} exceptions)"

    /** Collects what a [ProxyTargets] permits. Not thread safe: build on one thread, then share the policy. */
    public class Builder public constructor() {
        internal val servers = ArrayList<Server>()
        internal val networks = ArrayList<Network>()
        internal val exceptions = ArrayList<IpNetwork>()

        /**
         * Permits one server, by the name or the address and the port in [uri]: `coap://boiler.example.org`. Clients
         * have to write it the same way: its address does not stand for its name, nor the other way round.
         *
         * For a name, [within] is the network its address must be in, `10.30.0.0/16`. Without it whoever answers for
         * the name in DNS decides where the requests go. A name never leads to a loopback or link-local address; to
         * permit a server on the proxy's own host, write its address: `coap://127.0.0.1:5684`.
         *
         * @throws IllegalArgumentException when [uri] is no `coap` URI or has a path or a query, for `localhost`, for
         * an
         *   address that no request goes to, and when [within] is no network, or given for an address.
         */
        public fun server(uri: String, within: String? = null): Builder = apply {
            val parsed = CoapUri.parse(uri)
            require(parsed.scheme == CoapScheme.COAP) { "A forward proxy reaches servers over coap only: $uri" }
            require((parsed.pathSegments + parsed.querySegments).isEmpty()) {
                "A proxy target has a host and a port, but no path or query: $uri"
            }
            val host = normalized(parsed.host)
            require('%' !in host) { "An address with a zone cannot be a proxy target: $uri" }
            require(host != "localhost" && !host.endsWith(".localhost")) {
                "A name never leads to the proxy's own host; write its address: $uri"
            }
            val address = addressOf(host)
            require(address == null || !ProxyAddressRules.isNeverPermitted(address)) { "No request can go to $uri" }
            require(address == null || within == null) {
                "An address leads to no other one, so it has no network to be in: $uri"
            }
            servers += Server(host, parsed.port, within?.let(::parseNetwork))
        }

        /**
         * Permits every address in [cidr], `10.20.0.0/16` or `2001:db8:7::/48`, on [ports], when a client writes it
         * as an address. Loopback and link-local addresses need a [server] of their own.
         *
         * @throws IllegalArgumentException when [cidr] is no network or has bits after its prefix, and for [ports]
         * that are
         *   none.
         */
        public fun network(cidr: String, ports: IntRange = DEFAULT_PORTS): Builder = apply {
            require(!ports.isEmpty() && ports.first >= 1 && ports.last <= 65535) { "Not a range of ports: $ports" }
            networks += Network(parseNetwork(cidr), ports)
        }

        /**
         * Takes [address], one address or a network, out of everything else that is permitted, whether a client
         * writes it or a name leads there.
         *
         * @throws IllegalArgumentException when it is neither.
         */
        public fun except(address: String): Builder = apply { exceptions += parseNetwork(address) }

        /** The policy for what was added so far. */
        public fun build(): ProxyTargets = ProxyTargets(this)

        private fun parseNetwork(text: String): IpNetwork = requireNotNull(IpNetwork.parseOrNull(text)) {
            "Not an address, nor a network with its prefix length and no bits after it, such as 10.20.0.0/16: $text"
        }
    }

    private companion object {
        val DEFAULT_PORTS = CoapScheme.COAP.defaultPort..CoapScheme.COAP.defaultPort

        /** The address that [host] is, an IPv4-mapped IPv6 one as IPv4; null for a name. */
        fun addressOf(host: String): ByteArray? = IpLiteral.parse(host)?.withoutMapping()

        fun normalized(host: String): String = IpLiteral.canonical(host) ?: host.lowercase()
    }
}

/** The [ProxyTargets] that [block] lists. */
public fun ProxyTargets(block: ProxyTargets.Builder.() -> Unit): ProxyTargets =
    ProxyTargets.Builder().apply(block).build()
