package dev.kcoap.coap.client

import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ProtectedRequest
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext

/**
 * Sees in which security scope the exchanges of one call really went out. A call may take many, one per block, and message
 * security may switch to another context between any two of them; [CachingClient] files the response only when all had
 * the scope it looked up. An element of the call's coroutine context, so that it reaches every exchange, since they all run in
 * the caller's coroutine.
 */
internal class ScopeWitness : AbstractCoroutineContextElement(ScopeWitness) {
    private var isFirst = true

    /** The one scope of every exchange so far; null when there was none, one without a scope, or two that differ. */
    var scope: CacheScope? = null
        private set

    /** An exchange went out as [protected], or unprotected for null. */
    fun saw(protected: ProtectedRequest?) {
        val seen = if (protected == null) CacheScope.Unprotected else protected.cacheScope
        scope = if (isFirst || scope === seen) seen else null
        isFirst = false
    }

    companion object Key : CoroutineContext.Key<ScopeWitness>
}
