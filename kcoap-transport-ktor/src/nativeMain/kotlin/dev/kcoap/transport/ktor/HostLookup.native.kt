@file:OptIn(ExperimentalForeignApi::class)

package dev.kcoap.transport.ktor

import kotlinx.cinterop.CPointerVar
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.alloc
import kotlinx.cinterop.cValue
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.pointed
import kotlinx.cinterop.ptr
import kotlinx.cinterop.toKString
import kotlinx.cinterop.value
import kotlinx.io.IOException
import platform.posix.AF_UNSPEC
import platform.posix.EAI_SYSTEM
import platform.posix.SOCK_STREAM
import platform.posix.addrinfo
import platform.posix.errno
import platform.posix.freeaddrinfo
import platform.posix.gai_strerror
import platform.posix.getaddrinfo
import platform.posix.strerror

internal actual fun lookUpHost(name: String): List<IpAddress> = memScoped {
    val hints = cValue<addrinfo> {
        ai_family = AF_UNSPEC
        // Any one type, or every address comes once per type.
        ai_socktype = SOCK_STREAM
    }
    val result = alloc<CPointerVar<addrinfo>>()
    val status = getaddrinfo(name, null, hints, result.ptr)
    if (status != 0) {
        val reason = if (status == EAI_SYSTEM) strerror(errno) else gai_strerror(status)
        throw IOException(reason?.toKString() ?: "getaddrinfo failed with $status")
    }
    try {
        generateSequence(result.value) { it.pointed.ai_next }
            .mapNotNull { entry -> entry.pointed.ai_addr?.let(::socketAddressOf)?.ip }
            .toList()
    } finally {
        freeaddrinfo(result.value)
    }
}
