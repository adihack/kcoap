package dev.kcoap.transport.ktor

import platform.posix.MSG_NOSIGNAL

internal actual fun withoutSigpipe(descriptor: Int): Boolean = true

internal actual val SEND_FLAGS: Int = MSG_NOSIGNAL
