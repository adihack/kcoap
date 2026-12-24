@file:OptIn(ExperimentalForeignApi::class, UnsafeNumber::class)

package dev.kcoap.transport.ktor

import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.UIntVar
import kotlinx.cinterop.UnsafeNumber
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.pointed
import kotlinx.cinterop.ptr
import kotlinx.cinterop.readBytes
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.sizeOf
import kotlinx.cinterop.toKString
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import platform.posix.AF_INET
import platform.posix.AF_INET6
import platform.posix.IF_NAMESIZE
import platform.posix.if_indextoname
import platform.posix.if_nametoindex
import platform.posix.memcpy
import platform.posix.sockaddr
import platform.posix.sockaddr_in
import platform.posix.sockaddr_in6
import platform.posix.sockaddr_storage

/** The address family of a socket for [IpAddress]. */
internal val IpAddress.family: Int get() = if (isIpv6) AF_INET6 else AF_INET

/** Runs [block] with this address as the `sockaddr` the system calls take, and its length. */
internal inline fun <T> SocketAddress.useSockaddr(block: (CPointer<sockaddr>, UInt) -> T): T = memScoped {
    if (ip.isIpv6) {
        val address = alloc<sockaddr_in6>()
        address.sin6_family = AF_INET6.convert()
        address.sin6_port = networkOrder(port)
        address.sin6_flowinfo = 0u
        address.sin6_scope_id = ip.scopeId.toUInt()
        ip.bytes.usePinned { memcpy(address.sin6_addr.ptr, it.addressOf(0), 16u) }
        block(address.ptr.reinterpret(), sizeOf<sockaddr_in6>().convert())
    } else {
        val address = alloc<sockaddr_in>()
        address.sin_family = AF_INET.convert()
        address.sin_port = networkOrder(port)
        ip.bytes.usePinned { memcpy(address.sin_addr.ptr, it.addressOf(0), 4u) }
        block(address.ptr.reinterpret(), sizeOf<sockaddr_in>().convert())
    }
}

/** What a system call that fills in an address returned, and that address, null when it filled in none. */
internal inline fun <T> withSockaddr(call: (CPointer<sockaddr>, CPointer<UIntVar>) -> T): Pair<T, SocketAddress?> = memScoped {
    val address = alloc<sockaddr_storage>()
    // A call that leaves the address out leaves this, which is no IP family.
    address.ss_family = 0.convert()
    val length = alloc<UIntVar> { value = sizeOf<sockaddr_storage>().convert() }
    val pointer = address.ptr.reinterpret<sockaddr>()
    call(pointer, length.ptr) to socketAddressOf(pointer)
}

/** The IP address and port in [address], or null for another kind of address. */
internal fun socketAddressOf(address: CPointer<sockaddr>): SocketAddress? = when (address.pointed.sa_family.toInt()) {
    AF_INET -> address.reinterpret<sockaddr_in>().pointed.let {
        SocketAddress(IpAddress(it.sin_addr.ptr.readBytes(4)), hostOrder(it.sin_port))
    }
    AF_INET6 -> address.reinterpret<sockaddr_in6>().pointed.let {
        SocketAddress(IpAddress(it.sin6_addr.ptr.readBytes(16), it.sin6_scope_id.toInt()), hostOrder(it.sin6_port))
    }
    else -> null
}

internal actual fun interfaceIndex(name: String): Int = if_nametoindex(name).toInt()

internal actual fun interfaceName(index: Int): String? = memScoped {
    if_indextoname(index.toUInt(), allocArray(IF_NAMESIZE))?.toKString()
}

/** A port in network byte order. Every native target of kcoap is little-endian. */
private fun networkOrder(port: Int): UShort = (((port and 0xFF) shl 8) or (port ushr 8)).toUShort()

private fun hostOrder(port: UShort): Int = networkOrder(port.toInt()).toInt()
