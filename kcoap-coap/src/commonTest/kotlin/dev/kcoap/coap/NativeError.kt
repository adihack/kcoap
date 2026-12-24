package dev.kcoap.coap

/**
 * Throws what code that is not Kotlin can throw and `catch (e: Exception)` misses: on js and wasmJs a SyntaxError of
 * JavaScript, elsewhere a [Throwable] that is neither an [Exception] nor an [Error].
 */
internal expect fun throwNativeError(): Nothing
