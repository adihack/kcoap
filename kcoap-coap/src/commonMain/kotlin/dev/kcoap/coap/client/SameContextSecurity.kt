package dev.kcoap.coap.client

import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.stack.scope
import dev.kcoap.transport.Endpoint

/**
 * Protects requests that belong to [first] in its context, whichever [current] would choose by now. When the layer
 * cannot, [current] protects them as any other request, which fails unless that is in the same scope: the answer from
 * another context is not for whoever waits for this one's. [allowsAnother] is for a request whose answer nobody gets.
 * One that [current] would let out unprotected is not sent in any case: it names what [first] kept secret.
 */
internal class SameContextSecurity(
    private val first: ProtectedRequest,
    private val current: ClientMessageSecurity,
    private val allowsAnother: Boolean,
) : ClientMessageSecurity by current {
    override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? = first.cacheScope

    override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int): ProtectedRequest? {
        first.protectInSameContext(request, maxMessageSize)?.let { return it }
        val protected = current.protectRequest(request, peer, maxMessageSize)
            ?: throw ProtectedCall.protectionIsGone(peer)
        if (allowsAnother || protected.scope == first.cacheScope) return protected
        throw MessageSecurityException("The security context of the first request to $peer was replaced")
    }
}
