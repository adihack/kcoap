package dev.kcoap.transport.ktor

import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.EndpointResolver
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.transport.ChannelSecurityKind
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.TransportKind
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.withTimeoutOrNull

/**
 * An [EndpointResolver] that looks up the host names of `coap` URIs, which [EndpointResolver.Default] refuses. It asks
 * the platform, and so DNS, the hosts file and whatever else the host is set up to ask:
 *
 * ```
 * val client = CoapClient(KtorUdpTransport.bind(), scope, CoapClientConfig { resolver = DnsEndpointResolver() })
 * client.get("coap://device.example/temperature")
 * ```
 *
 * A request goes to one address of the host, since UDP does not tell whether anybody is there: the first IPv4 address,
 * or the first IPv6 one if there is no other. The lookup is repeated for every request, so a client follows a host to
 * a new address; the platform may keep an answer for a while, and a host with several addresses may be another machine
 * each time. An answer from DNS is as trustworthy as the network: only OSCORE proves who the peer is.
 *
 * **Protection installed for an address stays with it.** kcoap-edhoc-oscore's `PeerSecurity` keeps the result of a
 * handshake per endpoint, so when the host gets another address, a request to it fails until a handshake with the new
 * one is installed, but goes out **unprotected** where `allowUnprotected` is set. Do not combine the two.
 *
 * The lookup runs off the caller's thread. IP literals, `localhost` and the URIs of reliable transports, whose
 * connectors look names up themselves, resolve as [EndpointResolver.Default] does it. An IPv6 literal may have a zone,
 * written `coap://[fe80::1%25eth0]` in a URI (RFC 6874 §2). The host of a parsed [CoapUri] is in lower case, so an
 * interface whose name has capital letters goes by its index.
 *
 * @param timeout how long a lookup may take; then the request fails like one for an unknown host.
 * @param prefersIpv6 takes the first IPv6 address before an IPv4 one, for a transport bound to `::` in a network
 *   without IPv4. A [KtorUdpTransport] bound to an IPv4 address, on the native targets the default, reaches no IPv6 peer.
 * @throws IllegalArgumentException when [timeout] is not positive.
 */
public class DnsEndpointResolver internal constructor(
    private val timeout: Duration,
    private val prefersIpv6: Boolean,
    private val lookup: HostLookup,
) : EndpointResolver {
    public constructor(timeout: Duration = 5.seconds, prefersIpv6: Boolean = false) : this(timeout, prefersIpv6, HostLookup())

    init {
        require(timeout.isPositive()) { "The lookup timeout must be positive: $timeout" }
    }

    /**
     * The endpoint for [uri]'s host and port.
     *
     * @throws CoapException with [CoapException.Reason.UNRESOLVED_HOST] when the host has no address, the lookup takes
     *   longer than the timeout, or an IPv6 zone names no interface of this host.
     */
    override suspend fun resolve(uri: CoapUri): Endpoint {
        val host = uri.host.withPlainZone()
        return when {
            uri.scheme.kind == TransportKind.DATAGRAM && host != "localhost" -> Endpoint.Udp(addressOf(host).text, uri.port)
            uri.scheme.kind == TransportKind.BYTE_STREAM && '%' in host ->
                Endpoint.Tcp(host, uri.port, usesTls = uri.scheme.security == ChannelSecurityKind.TLS)
            else -> EndpointResolver.Default.resolve(uri)
        }
    }

    private suspend fun addressOf(host: String): IpAddress {
        val addresses = withTimeoutOrNull(timeout) { lookup.addressesOf(host) }
            ?: throw CoapException("Cannot resolve '$host': no answer within $timeout", CoapException.Reason.UNRESOLVED_HOST)
        return addresses.firstOrNull { it.isIpv6 == prefersIpv6 } ?: addresses.first()
    }

    override fun toString(): String = "DnsEndpointResolver(timeout=$timeout, prefersIpv6=$prefersIpv6)"

    /** An IPv6 literal with its zone as the system writes it: a URI has `%25` for the `%` before it. */
    private fun String.withPlainZone(): String {
        val zone = substringAfter('%', "")
        return if (':' in this && zone.startsWith("25") && zone.length > 2) substringBefore('%') + "%" + zone.drop(2) else this
    }
}
