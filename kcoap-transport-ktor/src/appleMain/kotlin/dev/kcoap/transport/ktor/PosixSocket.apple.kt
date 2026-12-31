package dev.kcoap.transport.ktor

import platform.posix.SOL_SOCKET
import platform.posix.SO_NOSIGPIPE

internal actual fun withoutSigpipe(descriptor: Int): Boolean = setOption(descriptor, SOL_SOCKET, SO_NOSIGPIPE, 1) == 0

internal actual val SEND_FLAGS: Int = 0
