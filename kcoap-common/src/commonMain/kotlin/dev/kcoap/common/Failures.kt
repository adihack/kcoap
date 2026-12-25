package dev.kcoap.common

/**
 * This throwable as the [Exception] that a failure boundary handles, one that catches what a callback of the
 * application, a transport or a platform throws so that it ends no more than the call it came from.
 *
 * Such a boundary catches [Throwable] and calls this: with `catch (e: Exception)` it would miss the errors of
 * JavaScript itself. On js and wasmJs a TypeError or a DOMException is a [Throwable] and no [Exception], although a full
 * `localStorage` or a mistake in a callback is no more fatal there than an exception is elsewhere. It comes back as the
 * cause of an exception with its text.
 *
 * On js a boundary still misses a thrown value that is no `Error` of JavaScript, as in `throw "text"`: Kotlin/JS does
 * not catch such a value even as a [Throwable]. Kotlin/Wasm does.
 *
 * A `CancellationException` comes back like any other; a boundary that suspends first asks whose it is.
 *
 * @throws Error this one, if it is an [Error] of Kotlin or the JVM, such as a failed assertion or a lack of memory,
 *   which no boundary handles.
 */
@InternalKcoapApi
public fun Throwable.asException(): Exception = when (this) {
    is Exception -> this
    is Error -> throw this
    else -> RuntimeException(toString(), this)
}
