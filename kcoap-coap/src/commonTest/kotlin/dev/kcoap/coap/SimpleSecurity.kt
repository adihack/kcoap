package dev.kcoap.coap

import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.transport.Endpoint

/**
 * A test's own security layer for a client, whose servers can verify every message at once. For the innermost layer only,
 * as [SimpleProtected].
 */
internal interface SimpleClientSecurity : ClientMessageSecurity {
    override suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean) = true
}

/**
 * A request of a test's own security layer, which has one context, and to which it does not matter when the exchange ends.
 * For the innermost layer only: a decorator delegates (`by`), so that it passes on what the layer it wraps relies on.
 */
internal interface SimpleProtected : ProtectedRequest {
    override suspend fun protectInSameContext(request: CoapMessage, maxMessageSize: Int): ProtectedRequest? = null
    override suspend fun onExchangeEnded() {}
}

/** The same for a server's layer, which asks for no freshness proof and never withdraws a context. */
internal interface SimpleUnprotected : UnprotectedRequest {
    override val challenge: CoapMessage? get() = null
    override suspend fun isCurrent(): Boolean = true
    override fun onObservationAdded() {}
    override fun onObservationRemoved() {}
}
