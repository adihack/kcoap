package dev.kcoap.coap.stack

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive

/**
 * Rethrows [e] when it says that the calling coroutine was cancelled, which every boundary lets pass; returns for
 * anything else, which the boundary then handles as a failure of what it called.
 *
 * The type does not tell the two apart. Application code and transports throw a CancellationException of their own
 * while nobody cancelled the caller: a `withTimeout` in a handler that expired, or a socket library that ended its own
 * job. Rethrown, it would end the coroutine silently, as if cancelled, with no answer and no log. What tells them apart
 * is the state of the calling coroutine, so call this in the `catch` block, in the coroutine that made the call. In a
 * [kotlinx.coroutines.NonCancellable] block it never rethrows, since nothing there reports the caller's cancellation.
 */
internal suspend fun rethrowOwnCancellation(e: Exception) {
    if (e is CancellationException && !currentCoroutineContext().isActive) throw e
}
