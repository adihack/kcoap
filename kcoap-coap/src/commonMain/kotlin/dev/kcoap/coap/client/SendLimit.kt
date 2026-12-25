package dev.kcoap.coap.client

import dev.kcoap.common.InternalKcoapApi
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.time.Duration
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * How long a request under message security may take to go out. The security layer finds it in its coroutine context,
 * and it stands still while the layer does what has limits of its own ([outsideSendLimit]): requests that go ahead of
 * this one, or waiting for other requests to end. EDHOC + OSCORE does both (RFC 9668 §3.2.1, §3.2.2 step 3.1). What is
 * left is what may hang without a limit, such as a sequence number store.
 *
 * A request that finds one in its context is message security's own: another request is being protected and waits for
 * it. So the endpoint keeps a place for it beyond its bounds.
 */
internal class SendLimit(private val limit: Duration) : AbstractCoroutineContextElement(SendLimit) {
    /** How many [pause]s are under way. */
    private val pauses = MutableStateFlow(0)

    /** Runs [block], but cancels it, and returns, once it has taken [limit] without a pause. */
    suspend fun run(block: suspend () -> Unit) {
        var isOver = false
        try {
            coroutineScope {
                val watch = launch(start = CoroutineStart.UNDISPATCHED) {
                    awaitEnd()
                    isOver = true
                    this@coroutineScope.cancel()
                }
                withContext(this@SendLimit) { block() }
                watch.cancel()
            }
        } catch (e: CancellationException) {
            if (!isOver) throw e
        }
    }

    /** Returns when [limit] has passed since the start or the last pause. */
    private suspend fun awaitEnd() {
        do {
            pauses.first { it == 0 }
            val isPaused = withTimeoutOrNull(limit) { pauses.first { it > 0 } } != null
        } while (isPaused)
    }

    suspend fun <T> pause(block: suspend () -> T): T {
        pauses.update { it + 1 }
        try {
            return block()
        } finally {
            pauses.update { it - 1 }
        }
    }

    companion object Key : CoroutineContext.Key<SendLimit>
}

/**
 * Runs [block], which has limits of its own, without counting it towards the [CoapClientConfig.requestTimeout] of the
 * request that message security is protecting; afterwards that request has the whole time again. For a
 * [dev.kcoap.coap.security.ClientMessageSecurity] that waits for other requests in one of its operations. What it sends
 * through a [CoapClient] itself is left out without this. Anywhere else it only runs [block].
 */
@InternalKcoapApi
public suspend fun <T> outsideSendLimit(block: suspend () -> T): T {
    val limit = currentCoroutineContext()[SendLimit] ?: return block()
    return limit.pause(block)
}
