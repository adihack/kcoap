package dev.kcoap.coap

import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.UnprotectedRequest

/**
 * A request of a test's own security layer, to which it does not matter when the exchange ends. For the innermost layer
 * only: a decorator delegates (`by`), so that it passes on what the layer it wraps relies on.
 */
internal interface SimpleProtected : ProtectedRequest {
    override suspend fun onExchangeEnded() {}
}

/** The same for a server's layer, which asks for no freshness proof and never withdraws a context. */
internal interface SimpleUnprotected : UnprotectedRequest {
    override val challenge: CoapMessage? get() = null
    override suspend fun isCurrent(): Boolean = true
    override fun onObservationAdded() {}
    override fun onObservationRemoved() {}
}
