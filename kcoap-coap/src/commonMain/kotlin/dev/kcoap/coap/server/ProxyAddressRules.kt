package dev.kcoap.coap.server

import dev.kcoap.transport.IpLiteral

/**
 * Which addresses a [ForwardProxy] never sends a request to, whatever its policy says, and which [ProxyTargets] permits
 * only where they are written out. Addresses are in the form of [IpLiteral.parse] of a canonical text, so an
 * IPv4-mapped IPv6 address is an IPv4 one here.
 */
internal object ProxyAddressRules {
    /** No single host (RFC 6890): "this network", multicast, reserved with the broadcast address, and unspecified. */
    private val NO_HOST = listOf("0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4", "::/128", "ff00::/8").map(IpNetwork::of)

    /** Loopback and link-local: the proxy's own host, and what trusts everybody on the same link. */
    private val HOST_OR_LINK = listOf("127.0.0.0/8", "169.254.0.0/16", "::1/128", "fe80::/10").map(IpNetwork::of)

    /**
     * IPv6 addresses with an IPv4 address inside, which a router or this host may send the packet on to, and its
     * first byte.
     */
    private val WITH_IPV4 = listOf(
        // IPv4-compatible (RFC 4291 §2.5.5.1), IPv4-translated (RFC 2765 §2.1), NAT64 (RFC 6052 §2.1), 6to4 (RFC 3056
        // §2).
        IpNetwork.of("::/96") to 12, IpNetwork.of("::ffff:0:0:0/96") to 12, IpNetwork.of("64:ff9b::/96") to 12,
        IpNetwork.of("2002::/16") to 2,
    )

    /**
     * NAT64 inside one network (RFC 8215). Where in such an address the IPv4 one is depends on the length of the prefix
     * that its operator took (RFC 6052 §2.2), so nobody here can tell which one that is.
     */
    private val LOCAL_NAT64 = IpNetwork.of("64:ff9b:1::/48")

    /** Teredo has the client's IPv4 address with every bit inverted (RFC 4380 §4). */
    private val TEREDO = IpNetwork.of("2001::/32")

    /** Whether [address] is the proxy's own host or its link, or may lead there. */
    fun isHostOrLink(address: ByteArray): Boolean = HOST_OR_LINK.any { address in it }

    /** Whether no request goes to [address] at all. */
    fun isNeverPermitted(address: ByteArray): Boolean {
        if (address in LOCAL_NAT64 || NO_HOST.any { address in it }) return true
        // What is inside only ever refuses: a policy that permits it has permitted the IPv4 address, not this one.
        return embedded(address)?.let { inside -> (NO_HOST + HOST_OR_LINK).any { inside in it } } == true
    }

    private fun embedded(address: ByteArray): ByteArray? {
        // ::1 is loopback and no IPv4-compatible address.
        if (address.size != 16 || isHostOrLink(address)) return null
        if (address in TEREDO) return ByteArray(4) { (address[12 + it].toInt() xor 0xFF).toByte() }
        val start = WITH_IPV4.firstOrNull { (network, _) -> address in network }?.second ?: return null
        return address.copyOfRange(start, start + 4)
    }
}
