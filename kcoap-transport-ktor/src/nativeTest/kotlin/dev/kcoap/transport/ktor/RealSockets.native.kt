@file:OptIn(ExperimentalForeignApi::class, ExperimentalNativeApi::class)

package dev.kcoap.transport.ktor

import dev.kcoap.transport.Endpoint
import kotlin.experimental.ExperimentalNativeApi
import kotlin.native.OsFamily
import kotlin.native.Platform
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.sizeOf
import kotlinx.cinterop.usePinned
import platform.posix.IPPROTO_TCP
import platform.posix.SHUT_WR
import platform.posix.SOCK_DGRAM
import platform.posix.SOCK_STREAM
import platform.posix.SOL_SOCKET
import platform.posix.SO_LINGER
import platform.posix.SO_RCVTIMEO
import platform.posix.TCP_NODELAY
import platform.posix.close
import platform.posix.connect
import platform.posix.errno
import platform.posix.linger
import platform.posix.recv
import platform.posix.send
import platform.posix.sendto
import platform.posix.setsockopt
import platform.posix.shutdown
import platform.posix.sockaddr
import platform.posix.socket
import platform.posix.timeval

/** A new blocking socket for the literal [host], and what [use] makes of it and the address. */
private inline fun <T> openRaw(host: String, port: Int, type: Int, use: (descriptor: Int, address: CPointer<sockaddr>, length: UInt) -> T): T {
    val address = SocketAddress(IpAddress.parse(host)!!, port)
    val descriptor = socket(address.ip.family, type, 0)
    check(descriptor >= 0) { "socket: errno $errno" }
    return address.useSockaddr { pointer, length -> use(descriptor, pointer, length) }
}

internal actual fun sendRawDatagram(to: Endpoint.Udp, bytes: ByteArray) {
    openRaw(to.host, to.port, SOCK_DGRAM) { descriptor, address, length ->
        // A pointer into an empty array does not exist, so one byte is pinned and none of it sent.
        val sent = (if (bytes.isEmpty()) ByteArray(1) else bytes).usePinned { pinned ->
            sendto(descriptor, pinned.addressOf(0), bytes.size.convert(), 0, address, length)
        }
        val error = errno
        close(descriptor)
        check(sent == bytes.size.toLong()) { "sendto: $sent, errno $error" }
    }
}

internal actual val LARGEST_DATAGRAM: Int = if (Platform.osFamily == OsFamily.LINUX) 65507 else 9216

internal actual fun connectRaw(to: Endpoint.Tcp): RawTcpClient {
    val descriptor = openRaw(to.host, to.port, SOCK_STREAM) { descriptor, address, length ->
        check(connect(descriptor, address, length) == 0) { "connect: errno $errno" }
        descriptor
    }
    setOption(descriptor, IPPROTO_TCP, TCP_NODELAY, 1)
    memScoped {
        val timeout = alloc<timeval> { tv_sec = 15.convert() }
        setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, timeout.ptr, sizeOf<timeval>().convert())
    }
    return object : RawTcpClient {
        override fun send(bytes: ByteArray) {
            val sent = bytes.usePinned { send(descriptor, it.addressOf(0), bytes.size.convert(), SEND_FLAGS) }
            check(sent == bytes.size.toLong()) { "send: $sent, errno $errno" }
        }

        override fun receive(count: Int): ByteArray {
            val buffer = ByteArray(count)
            var filled = 0
            while (filled < count) {
                val read = buffer.usePinned { recv(descriptor, it.addressOf(filled), (count - filled).convert(), 0) }
                check(read >= 0) { "recv: errno $errno" }
                if (read == 0L) break
                filled += read.toInt()
            }
            return buffer.copyOf(filled)
        }

        override fun shutdownOutput() {
            shutdown(descriptor, SHUT_WR)
        }

        override fun reset() {
            memScoped {
                val option = alloc<linger> {
                    l_onoff = 1
                    l_linger = 0
                }
                setsockopt(descriptor, SOL_SOCKET, SO_LINGER, option.ptr, sizeOf<linger>().convert())
            }
            close()
        }

        override fun close() {
            close(descriptor)
        }
    }
}
