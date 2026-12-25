package dev.kcoap.transport.ktor.websocket.server

import dev.kcoap.transport.IpLiteral

/**
 * Where a web page comes from, as a browser names it in the Origin header (RFC 6454 §4, §6.2). Two origins are the
 * same when scheme, host and port are (§5). [port] is null where the text has none and the [scheme] no default.
 */
internal data class WebOrigin(val scheme: String, val host: String, val port: Int?) {
    /** Whether no DNS answer decides where [host] leads: an address, or `localhost`, which browsers resolve themselves. */
    val isHostFixed: Boolean get() = host == "localhost" || IpLiteral.parse(host) != null

    /** RFC 6454 §6.2: without the port where it is the scheme's default. */
    override fun toString(): String {
        val authority = if (':' in host) "[$host]" else host
        return if (port == DEFAULT_PORTS[scheme]) "$scheme://$authority" else "$scheme://$authority:$port"
    }

    companion object {
        private val DEFAULT_PORTS = mapOf("http" to 80, "https" to 443)

        /**
         * A scheme, a host and perhaps a port, of the characters that browsers write there. Whatever matches has no
         * line break and no control character and is short, so it can be logged as it is.
         */
        private val SERIALIZED =
            Regex("""([a-z][a-z0-9+.-]{0,31})://(\[[0-9a-f:.]{2,45}]|[a-z0-9._-]{1,253})(?::([0-9]{1,5}))?""")

        /** The origin that [text] is, or null when it is `null`, several of them, one with a path, or anything else. */
        fun parseOrNull(text: String): WebOrigin? {
            val (scheme, host, port) = SERIALIZED.matchEntire(text.lowercase())?.destructured ?: return null
            val number = if (port.isEmpty()) DEFAULT_PORTS[scheme] else port.toInt()
            if (number != null && number > 65535) return null
            val literal = host.removeSurrounding("[", "]")
            // One address has many texts, of which RFC 5952 makes one canonical. What is in brackets is an address.
            val canonical = IpLiteral.canonical(literal) ?: if (literal == host) host else return null
            return WebOrigin(scheme, canonical, number)
        }
    }
}
