package dev.kcoap.coap.client

import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.failureOf
import dev.kcoap.coap.stack.scope
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/**
 * Protects requests that belong to [first] in its context, whichever [current] would choose by now, and none once the
 * protection of the server was removed. When the layer cannot, [current] protects them as any other request, which
 * fails unless that is in the same scope: the answer from another context is not for whoever waits for this one's.
 *
 * [isLast] is for the request that ends an observation, whose answer nobody gets: it goes out also after a removal, and
 * in another context if need be, but never unprotected, since it names what [first] kept secret.
 */
internal class SameContextSecurity(
    private val first: ProtectedRequest,
    private val current: ClientMessageSecurity,
    private val isLast: Boolean,
) : ClientMessageSecurity by current {
    override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? = first.cacheScope

    override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int): ProtectedRequest {
        if (!isLast) return first.protectAnother(request, peer, maxMessageSize, current, mustBeSame = true)
        return first.protectInSameContext(request, maxMessageSize)
            ?: current.protectRequest(request, peer, maxMessageSize)
            ?: throw protectionIsGone(peer)
    }
}

/**
 * Protects [request], which goes with this one, in the context of this one if [security] has replaced that. Where the
 * layer cannot use it any more, the request goes out in the new context, or with [mustBeSame] fails
 * ([isContextGone]). It also fails when [security] would not protect it at all.
 */
internal suspend fun ProtectedRequest.protectAnother(
    request: CoapMessage,
    peer: Endpoint,
    maxMessageSize: Int,
    security: ClientMessageSecurity,
    mustBeSame: Boolean,
): ProtectedRequest {
    val mayBeReplaced = try {
        val now = security.cacheScope(request, peer)
        now !== CacheScope.Unprotected && (now == null || now !== cacheScope)
    } catch (thrown: Throwable) {
        failureOf(thrown)
        // protectRequest says what is wrong, such as that the protection was removed.
        false
    }
    if (mayBeReplaced) protectInSameContext(request, maxMessageSize)?.let { return it }
    val protected = security.protectRequest(request, peer, maxMessageSize) ?: throw protectionIsGone(peer)
    if (protected.scope === cacheScope) return protected
    // Another one all the same: it may have taken the place of this one just now.
    val same = try {
        if (mayBeReplaced) null else protectInSameContext(request, maxMessageSize)
    } catch (e: Throwable) {
        withContext(NonCancellable) { protected.onExchangeEnded() }
        throw e
    }
    if (same == null && !mustBeSame) return protected
    withContext(NonCancellable) { protected.onExchangeEnded() }
    if (same != null) return same
    throw MessageSecurityException(
        "The security context for $peer was replaced; what began in the old one does not go on in another",
        cause = ContextGone(),
    )
}

/** Why a request that belongs to a protected one is not sent. */
internal fun protectionIsGone(peer: Endpoint): MessageSecurityException =
    MessageSecurityException("The protection for $peer was removed; what began under it does not go on without")

/** Tells a request that was not sent for want of its context ([protectAnother]) from other failures of the layer. */
private class ContextGone : Exception("The context of the first request cannot be used any more")

/** Whether a request was not sent since it belongs to one whose context the layer replaced and cannot use any more. */
internal val CoapException.isContextGone: Boolean get() = cause?.cause is ContextGone
