package dev.kcoap.transport.ktor

import dev.kcoap.transport.IpLiteral

/**
 * An IP address as the socket calls take and report it: 4 or 16 bytes, and for a link-local IPv6 address the
 * index of its interface as [scopeId], without which it names no host (RFC 4007 §6); else 0.
 */
internal class IpAddress(val bytes: ByteArray, val scopeId: Int = 0) {
    val isIpv6: Boolean get() = bytes.size == 16

    /** The address in [IpLiteral] form, with the zone of a scoped one. */
    val text: String get() = IpLiteral.format(bytes) + if (scopeId == 0) "" else "%$scopeId"

    override fun toString(): String = text

    companion object {
        /** The address [host] is the literal of; null for a name. */
        fun parse(host: String): IpAddress? = IpLiteral.parse(host)?.let { IpAddress(it) }
    }
}

/** An IP address and a port. */
internal class SocketAddress(val ip: IpAddress, val port: Int)
