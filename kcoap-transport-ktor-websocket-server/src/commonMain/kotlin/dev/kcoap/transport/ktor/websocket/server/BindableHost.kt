package dev.kcoap.transport.ktor.websocket.server

import dev.kcoap.transport.IpLiteral

/** Whether ktor's server engines bind to the IPv6 address they are given on this platform. */
internal expect val engineBindsIpv6Addresses: Boolean

/**
 * The host to give the engine for [host], so that it does not listen on more interfaces than asked for: [host] itself
 * where the engine [bindsIpv6Addresses]. Elsewhere `localhost`, which may name `::1` first, becomes 127.0.0.1, and an
 * IPv6 literal is refused, but for `::`, which is every interface anyway.
 */
internal fun bindableHost(host: String, bindsIpv6Addresses: Boolean): String {
    if (bindsIpv6Addresses) return host
    if (host.equals("localhost", ignoreCase = true)) return "127.0.0.1"
    require(':' !in host || IpLiteral.canonical(host.removeSurrounding("[", "]")) == "::") {
        "ktor's server engine cannot bind to one IPv6 address on this platform and would listen on every interface " +
            "instead of $host; use an IPv4 address, or :: for every interface"
    }
    return host
}
