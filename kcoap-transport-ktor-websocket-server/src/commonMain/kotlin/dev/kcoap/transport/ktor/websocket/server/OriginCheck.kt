package dev.kcoap.transport.ktor.websocket.server

/**
 * Whether the page that opens a WebSocket may do so (RFC 6455 §10.2), by the Origin and Host headers of its handshake:
 * one of [allowedOrigins], or a page of this server itself. The reasons for each rule are in
 * docs/adr/0023-web-origins.md.
 */
internal class OriginCheck(allowedOrigins: List<String>, private val servesTls: Boolean) {
    private val allowed: Set<WebOrigin> = allowedOrigins.mapTo(HashSet()) { text ->
        val origin = WebOrigin.parseOrNull(text)
        require(origin != null && origin.scheme !in SOCKET_SCHEMES) {
            "Not the origin of a web page, which is scheme://host[:port] without a path or a wildcard, such as " +
                "https://app.example: $text"
        }
        origin
    }

    /**
     * Why a handshake with these [origins] and [hosts], the values of its Origin and Host headers, is refused, or null
     * when it is not. The text has nothing from the headers but an origin that was parsed, so it can be logged.
     */
    fun refusal(origins: List<String>, hosts: List<String>): String? {
        // RFC 6455 §4.1: a browser always sends one, so this is another client, which could write there what it likes.
        if (origins.isEmpty()) return null
        if (origins.size > 1) return "it has ${origins.size} Origin headers"
        val text = origins.single()
        if (text == "null") return "its page has no origin (Origin: null), like a sandboxed frame or a local file"
        val page = WebOrigin.parseOrNull(text) ?: return "its Origin header is not the origin of a web page"
        if (page in allowed) return null
        // The Host header does not say whether the browser used TLS, which a proxy may have ended, so a Host without a
        // port has the default port of the page's scheme.
        val own = hosts.singleOrNull()?.let { WebOrigin.parseOrNull("${page.scheme}://$it") }
        return when {
            page != own ->
                "its page is from $page, which is neither the host that the request is for nor one of allowedOrigins"
            page.scheme == "https" -> null
            page.scheme == "http" && page.isHostFixed && !servesTls -> null
            else ->
                "its page is from $page, the host that the request is for, but without TLS a page of any server can " +
                    "say so (DNS rebinding): if this server has that name, add $page to allowedOrigins"
        }
    }

    private companion object {
        /** A WebSocket's own URI in the list is a mistake: no page comes from one. */
        val SOCKET_SCHEMES = setOf("ws", "wss", "coap+ws", "coaps+ws")
    }
}
