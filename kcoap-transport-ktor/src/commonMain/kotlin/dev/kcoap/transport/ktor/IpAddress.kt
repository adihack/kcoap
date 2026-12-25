package dev.kcoap.transport.ktor

import dev.kcoap.transport.IpLiteral

/**
 * An IP address as the socket calls take and report it: 4 or 16 bytes, and for an IPv6 address the index of the
 * interface it is reached through as [scopeId], or 0. A link-local address names no host without one: each link may
 * have its own `fe80::1` (RFC 4007 §4).
 */
internal class IpAddress(val bytes: ByteArray, val scopeId: Int = 0) {
    val isIpv6: Boolean get() = bytes.size == 16

    /** In fe80::/10 (RFC 4291 §2.5.6). */
    val isLinkLocal: Boolean get() = isIpv6 && bytes[0] == 0xFE.toByte() && (bytes[1].toInt() and 0xC0) == 0x80

    /** The address in [IpLiteral] form, without its interface. */
    val literal: String get() = IpLiteral.format(bytes)

    /**
     * The address as an endpoint names it: a link-local one with its zone (RFC 4007 §11), which is the name of the
     * interface, or the index if it has no name; any other address is unique without one.
     */
    val text: String get() = if (scopeId == 0 || !isLinkLocal) literal else "$literal%${interfaceName(scopeId) ?: scopeId}"

    override fun toString(): String = text

    companion object {
        /**
         * The address [host] is the literal of, with the interface that an IPv6 zone names or numbers; null for a name.
         *
         * @throws IllegalArgumentException when this host has no interface of that name.
         */
        fun parse(host: String): IpAddress? {
            val bytes = IpLiteral.parse(host.substringBefore('%')) ?: return null
            if ('%' !in host) return IpAddress(bytes)
            if (bytes.size != 16) return null
            val zone = host.substringAfter('%')
            val index = if (zone.all { it in '0'..'9' }) zone.toIntOrNull() ?: 0 else interfaceIndex(zone)
            require(index > 0) { "This host has no network interface '$zone'" }
            return IpAddress(bytes, index)
        }
    }
}

/** An IP address and a port. */
internal class SocketAddress(val ip: IpAddress, val port: Int) {
    override fun toString(): String = if (ip.isIpv6) "[$ip]:$port" else "$ip:$port"
}

/** The index of the network interface [name], 0 when there is none. */
internal expect fun interfaceIndex(name: String): Int

/** The name of the network interface with this [index], null when there is none. */
internal expect fun interfaceName(index: Int): String?
