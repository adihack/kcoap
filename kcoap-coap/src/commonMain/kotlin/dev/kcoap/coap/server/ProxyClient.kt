package dev.kcoap.coap.server

import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.IpLiteral

/**
 * Whom a request or an observation counts for in the limits of a [ForwardProxy], which have equal shares for equal ones.
 *
 * Over UDP and DTLS that is the address without the port, of which a client has as many as it likes. With IPv6 it is the
 * network of the address, the first 64 bits (RFC 4291 §2.5.4), for the same reason, but not on a link-local address,
 * whose network is the same for everybody. A connection counts by itself, as what is in front of the server may give all
 * of them one address. One whose address nobody verified never counts for the client that really has that address.
 */
internal class ProxyClient private constructor(private val address: Any, val isUnverified: Boolean) {
    override fun equals(other: Any?): Boolean =
        other is ProxyClient && address == other.address && isUnverified == other.isUnverified

    override fun hashCode(): Int = 31 * address.hashCode() + isUnverified.hashCode()

    override fun toString(): String = "ProxyClient($address${if (isUnverified) ", unverified" else ""})"

    companion object {
        private const val PREFIX_BYTES = 8
        private val LINK_LOCAL = IpNetwork.of("fe80::/10")

        fun of(peer: Endpoint, isUnverified: Boolean): ProxyClient {
            val datagram = (if (peer is Endpoint.Secure) peer.via else peer) as? Endpoint.Udp
            return ProxyClient(datagram?.let { networkOf(it.host) } ?: peer, isUnverified)
        }

        private fun networkOf(host: String): String {
            val bytes = IpLiteral.parse(host)
            if (bytes == null || bytes.size != 2 * PREFIX_BYTES || bytes in LINK_LOCAL) return host
            return IpLiteral.format(bytes.copyOf(PREFIX_BYTES).copyOf(2 * PREFIX_BYTES))
        }
    }
}
