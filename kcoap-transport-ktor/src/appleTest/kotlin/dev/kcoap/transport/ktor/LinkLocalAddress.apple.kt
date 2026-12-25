@file:OptIn(ExperimentalForeignApi::class)

package dev.kcoap.transport.ktor

import kotlinx.cinterop.CPointerVar
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.pointed
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.value
import platform.darwin.freeifaddrs
import platform.darwin.getifaddrs
import platform.darwin.ifaddrs

internal actual fun linkLocalAddress(): IpAddress? = memScoped {
    val list = alloc<CPointerVar<ifaddrs>>()
    check(getifaddrs(list.ptr) == 0) { "getifaddrs failed" }
    try {
        generateSequence(list.value) { it.pointed.ifa_next }
            .mapNotNull { entry -> entry.pointed.ifa_addr?.let { socketAddressOf(it.reinterpret())?.ip } }
            .firstOrNull { it.isLinkLocal && it.scopeId != 0 }
    } finally {
        freeifaddrs(list.value)
    }
}
