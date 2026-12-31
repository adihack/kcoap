package dev.kcoap.coap.stack

import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOption
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ProtectedRequest

/**
 * An Echo value and the security association it came over, the only one it may go back to: "A client MUST only send
 * Echo option values to endpoints it received them from (where, as defined in Section 1.2 of [RFC7252], the security
 * association is part of the endpoint)" (RFC 9175 §2.3).
 *
 * [link] names a DTLS session or a connection, since a new one is never equal to it, and [scope] the context of message
 * security. That may give no name (null, [ProtectedRequest.cacheScope]). Then nothing can notice that a context was
 * replaced, and the value stays with the request it was asked for.
 *
 * @property target what the request told a proxy of its server ([proxyTarget]); the value goes back to that one only.
 * @property isOptional whether nobody asked for it yet: a request that has no room for it goes out without.
 */
internal class BoundEcho(
    val value: ByteArray,
    val link: PeerLink,
    val scope: CacheScope?,
    val target: List<CoapOption> = emptyList(),
    val isOptional: Boolean = false,
) {
    /** Whether a request on [link] that is protected in [scope] goes over the association the value came from. */
    fun belongsTo(link: PeerLink, scope: CacheScope?): Boolean = this.link == link && this.scope === scope
}

/** What names the context this protects a request with; [CacheScope.Unprotected] for a request without protection. */
internal val ProtectedRequest?.scope: CacheScope? get() = if (this == null) CacheScope.Unprotected else cacheScope

/**
 * The options that name the server a request to a proxy is meant for (RFC 7252 §5.10.1, §5.10.2), as they are, which
 * tells the servers behind one proxy apart; empty for a request to its peer itself. Message security leaves them
 * outside (RFC 8613 §4.1.3.3).
 */
internal val CoapMessage.proxyTarget: List<CoapOption>
    get() {
        val isForProxy = CoapOptions.PROXY_SCHEME.number in options || CoapOptions.PROXY_URI.number in options
        return if (isForProxy) options.filter { it.number in PROXY_TARGET } else emptyList()
    }

private val PROXY_TARGET =
    with(CoapOptions) { listOf(PROXY_SCHEME, PROXY_URI, URI_HOST, URI_PORT) }.map { it.number }.toSet()

/** This request with the Echo value [echo] (RFC 9175 §2.2). */
internal fun CoapMessage.withEcho(echo: ByteArray): CoapMessage = toBuilder().options { echo(echo) }.build()
