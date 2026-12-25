package dev.kcoap.coap.client

import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.failureOf
import dev.kcoap.coap.stack.scope
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.Volatile
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext

/**
 * Keeps a call, or an observation, under message security once one of its requests was protected, and in the same
 * context. It may take many, one for each block, and between any two of them the application may remove the protection
 * of the server, or a new handshake replace it:
 *
 * - Where the layer lets unprotected requests out (`allowUnprotected`), the rest of the body would go in plaintext after
 *   a removal, and anybody could answer. The call fails instead. One that began unprotected may go on protected.
 * - A server keeps a body for the identity that began it (ADR 0008), so it refuses the rest of an upload that comes from
 *   another context, and the rest of a download is what the other one may see. So the old context protects the call to
 *   its end. Where the layer or the server cannot use it any more, the call begins again in the new one if that is safe
 *   ([BlockwiseClient]), and fails otherwise.
 *
 * An element of the call's coroutine context, so that it reaches every exchange, since they all run in the caller's
 * coroutine. A request that message security sends meanwhile is a call of its own.
 */
internal class ProtectedCall : AbstractCoroutineContextElement(ProtectedCall) {
    /** The request whose context the call is in; the blocks of a Q-Block body may be protected in several coroutines. */
    @Volatile
    private var first: ProtectedRequest? = null

    /** Whether the call began again: then nothing of it may go unprotected, although it is in no context for now. */
    @Volatile
    private var isBegunAgain = false

    /** The context that the layer would choose by now for the latest request. */
    @Volatile
    private var scopeNow: suspend () -> CacheScope? = { null }

    /** [security] for the next request of this call. */
    fun under(security: ClientMessageSecurity): ClientMessageSecurity = object : ClientMessageSecurity by security {
        /** The context of the call, not a newer one: an Echo value goes back only in the one it came in (RFC 9175 §2.3). */
        override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? {
            val before = first ?: return security.cacheScope(request, peer)
            return before.scope
        }

        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest? {
            scopeNow = { security.cacheScope(request, peer) }
            val before = first
            if (before == null) {
                val protected = security.protectRequest(request, peer, maxMessageSize)
                if (protected == null && isBegunAgain) throw protectionIsGone(peer)
                first = protected
                return protected
            }
            val another = before.protectAnother(request, peer, maxMessageSize, security, isLaterPart(request))
            if (another.scope !== before.scope) first = another
            return another
        }
    }

    /**
     * Whether the call may begin again in a new context, after its latest request failed with [failure]: this client has
     * one by now, perhaps since that request was on its way, and the server answered without protection that it does not
     * know the old one, or the layer cannot use that. Anybody may have sent such an answer. All it does is have the call
     * begin again, once for each new context, in one that the client has chosen itself; whether that may run a handler
     * twice is for the caller to say (ADR 0008).
     */
    suspend fun beginsAgainAfter(failure: CoapException): Boolean {
        val isUnknown = failure.reason == CoapException.Reason.UNVERIFIED_RESPONSE && isReplaced()
        if (!isUnknown && !failure.isContextGone) return false
        isBegunAgain = true
        first = null
        return true
    }

    /** Whether the layer would protect the latest request in another context than the call's by now. */
    private suspend fun isReplaced(): Boolean {
        val before = first ?: return false
        val now = try {
            scopeNow()
        } catch (thrown: Throwable) {
            failureOf(thrown)
            null
        }
        return now != null && now !== CacheScope.Unprotected && now !== before.scope
    }

    /** Whether [request] means something only to a server that has, or had, the earlier blocks of the same client. */
    private fun isLaterPart(request: CoapMessage): Boolean {
        val options = request.options
        return options.qBlock1 != null ||
            (listOfNotNull(options.block1, options.block2) + options.qBlock2List).any { it.number > 0 }
    }

    companion object Key : CoroutineContext.Key<ProtectedCall>
}
