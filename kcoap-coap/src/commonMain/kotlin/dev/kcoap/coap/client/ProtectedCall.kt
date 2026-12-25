package dev.kcoap.coap.client

import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.Volatile
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext

/**
 * Keeps a call, or an observation, under message security once one of its requests was protected. It may take many, one
 * for each block, and the application may remove the protection of the server between any two of them. Where the layer
 * lets unprotected requests out (`allowUnprotected`), the rest of the body would then go in plaintext, and anybody
 * could answer. A call that began unprotected may go on protected.
 *
 * An element of the call's coroutine context, so that it reaches every exchange, since they all run in the caller's
 * coroutine. A request that message security sends meanwhile is a call of its own.
 */
internal class ProtectedCall : AbstractCoroutineContextElement(ProtectedCall) {
    /** Once true it stays so; the blocks of a Q-Block body may be protected in several coroutines. */
    @Volatile
    private var isProtected = false

    /** [security] for the next request of this call. */
    fun under(security: ClientMessageSecurity): ClientMessageSecurity = object : ClientMessageSecurity by security {
        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest? {
            val protected = security.protectRequest(request, peer, maxMessageSize)
            if (protected == null && isProtected) throw protectionIsGone(peer)
            if (protected != null) isProtected = true
            return protected
        }
    }

    companion object Key : CoroutineContext.Key<ProtectedCall> {
        /** Why a request that belongs to a protected one is not sent. */
        fun protectionIsGone(peer: Endpoint): MessageSecurityException =
            MessageSecurityException("The protection for $peer was removed; what began under it does not go on without")
    }
}
