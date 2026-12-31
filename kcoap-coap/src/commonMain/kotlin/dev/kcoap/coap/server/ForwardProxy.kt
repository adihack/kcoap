package dev.kcoap.coap.server

import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.EndpointResolver
import dev.kcoap.coap.stack.CoapEndpoint

/**
 * Makes a [CoapServer] a forward-proxy as well (RFC 7252 §5.7.2), set as [CoapServerConfig.proxy]: a request that names
 * another server in Proxy-Uri or Proxy-Scheme goes on to that server, over UDP, and the client gets its answer. Clients
 * may come over any transport the server's endpoint has, so a page in a browser reaches devices that speak CoAP over
 * UDP:
 *
 * ```
 * val devices = CoapEndpoint(KtorUdpTransport.bind(), scope)
 * val server = CoapServer(
 *     listOf(KtorWebSocketListener.start(CIO, port = 8080)), scope,
 *     CoapServerConfig(
 *         proxy = ForwardProxy(
 *             addresses = listOf(CoapUri.parse("coap+ws://gateway.example.org:8080")),
 *             policy = ProxyTargets { network("10.20.0.0/16") },
 *             upstream = devices,
 *         ),
 *     ),
 * )
 * ```
 *
 * On the other side `CoapClientConfig.proxy` sends a client's requests here.
 *
 * **Only what [policy] permits.** Everybody who reaches the proxy reaches those servers, from inside your network and
 * with the proxy's address. So the servers must not trust that address, and need security of their own.
 *
 * **What it does.** Block-wise transfer, Observe, tokens and Message IDs belong to one side each (RFC 7959 §2.10, RFC
 * 7641 §5): the server takes a client's upload together before it goes on, and the clients that observe one resource
 * share one registration with its server. No-Response (RFC 7967) holds on both sides, and no request passes more proxies
 * than its Hop-Limit allows (RFC 8768). Options that it does not know go on when their number
 * says that this is safe, and lead to 4.02 otherwise (RFC 7252 §5.7.1).
 *
 * **End-to-end security.** A message with an OSCORE option goes through as it is, and the proxy needs no key for it
 * (RFC 8613 §10). It sees the server's host and port, and how much is said when, but not what. That goes for EDHOC as
 * well.
 *
 * **What it does not do.** It keeps no responses for others (RFC 7252 §5.7.1 makes that a MAY), reaches no server
 * over DTLS, TCP or a WebSocket, passes no Q-Block (RFC 9177), no multicast and no HTTP, and is no reverse-proxy.
 * What it does not forward gets 5.05 Proxying Not Supported, the same one whatever the reason, so that it tells
 * nothing about the network behind it.
 *
 * @property addresses how clients reach this proxy: each scheme, host and port that they may use for it, by name and
 *   by address, without a path or a query. A request that names one of these is for the server's own resources (RFC
 *   7252 §5.7.2 MUST). Leave out one and a request to it is refused or, where [policy] permits it, forwarded to this
 *   very server, which then takes the proxy for the client. The host or port that a request leaves out is the one it
 *   was sent to (§6.5), which is the one of the entry with the client's scheme and address family. Where several
 *   entries of one scheme differ there, the proxy cannot know, and answers 4.00 instead of asking the wrong server:
 *   that is every request without Uri-Port for a proxy on two ports, and one without Uri-Host for a proxy on two IPv4
 *   addresses. Where TLS ends in front of the server, list only the addresses in front, with their secure schemes.
 * @property policy which servers clients may reach. There is no default.
 * @property upstream the endpoint the requests go out on, which needs a datagram transport. One of its own, not the
 *   server's, keeps the traffic and the limits of the two sides apart. It is the application's: closing the server
 *   does not close it.
 * @throws IllegalArgumentException without an address, for one with a path or a query, for an [upstream] without a
 *   datagram transport, and when [policy] is a [ProxyTargets] with a name in it but the
 *   [resolver][ForwardProxyConfig.resolver] looks none up.
 */
public class ForwardProxy(
    addresses: List<CoapUri>,
    public val policy: ProxyPolicy,
    public val upstream: CoapEndpoint,
    public val config: ForwardProxyConfig = ForwardProxyConfig.Default,
) {
    public val addresses: List<CoapUri> = addresses.toList()

    init {
        require(this.addresses.isNotEmpty()) { "A proxy has to know its own addresses (RFC 7252 §5.10.2)" }
        for (address in this.addresses) {
            require((address.pathSegments + address.querySegments).isEmpty()) {
                "An address of a proxy has a scheme, a host and a port, but no path or query: $address"
            }
        }
        require(upstream.transport != null) {
            "A forward proxy asks its servers over UDP, and its upstream endpoint has no datagram transport: $upstream"
        }
        require((policy as? ProxyTargets)?.hasNames != true || config.resolver !== EndpointResolver.Default) {
            "The proxy's targets have names, which its resolver does not look up. Set ForwardProxyConfig.resolver, " +
                "for example to a DnsEndpointResolver of kcoap-transport-ktor"
        }
    }

    override fun toString(): String = "ForwardProxy($addresses, $policy, $config)"
}
