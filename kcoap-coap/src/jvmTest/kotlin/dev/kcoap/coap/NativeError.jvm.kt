package dev.kcoap.coap

internal actual fun throwNativeError(): Nothing = throw NoException()

private class NoException : Throwable("neither an Exception nor an Error")
