package dev.kcoap.coap.stack

import dev.kcoap.coap.CoapMessage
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
 * @property isOptional whether nobody asked for it yet: a request that has no room for it goes out without.
 */
internal class BoundEcho(
    val value: ByteArray,
    val link: PeerLink,
    val scope: CacheScope?,
    val isOptional: Boolean = false,
) {
    /** Whether a request on [link] that is protected in [scope] goes over the association the value came from. */
    fun belongsTo(link: PeerLink, scope: CacheScope?): Boolean = this.link == link && this.scope === scope
}

/** What names the context this protects a request with; [CacheScope.Unprotected] for a request without protection. */
internal val ProtectedRequest?.scope: CacheScope? get() = if (this == null) CacheScope.Unprotected else cacheScope

/** This request with the Echo value [echo] (RFC 9175 §2.2). */
internal fun CoapMessage.withEcho(echo: ByteArray): CoapMessage = toBuilder().options { echo(echo) }.build()
