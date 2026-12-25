package dev.kcoap.transport.ktor

import dev.kcoap.transport.Endpoint
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.NetworkInterface
import java.net.Socket

internal actual fun linkLocalAddress(): IpAddress? = NetworkInterface.getNetworkInterfaces().asSequence()
    .filter { it.isUp }
    .flatMap { it.inetAddresses.asSequence() }
    .map(::ipAddressOf)
    .firstOrNull { it.isLinkLocal && it.scopeId != 0 }

internal actual fun sendRawDatagram(to: Endpoint.Udp, bytes: ByteArray) {
    DatagramSocket().use { it.send(DatagramPacket(bytes, bytes.size, InetAddress.getByName(to.host), to.port)) }
}

internal actual val LARGEST_DATAGRAM: Int = if (System.getProperty("os.name").startsWith("Mac")) 9216 else 65507

/** Up to [count] bytes, fewer if the stream ends before: `InputStream.readNBytes`, which Android has from API level 33 on. */
internal fun InputStream.readUpTo(count: Int): ByteArray {
    val bytes = ByteArray(count)
    var size = 0
    while (size < count) {
        val read = read(bytes, size, count - size)
        if (read < 0) break
        size += read
    }
    return bytes.copyOf(size)
}

internal actual fun connectRaw(to: Endpoint.Tcp): RawTcpClient {
    val socket = Socket(to.host, to.port).apply {
        tcpNoDelay = true
        soTimeout = 15_000
    }
    return object : RawTcpClient {
        override fun send(bytes: ByteArray) {
            socket.outputStream.write(bytes)
        }

        override fun receive(count: Int): ByteArray = socket.inputStream.readUpTo(count)

        override fun shutdownOutput() {
            socket.shutdownOutput()
        }

        override fun reset() {
            socket.setSoLinger(true, 0)
            socket.close()
        }

        override fun close() {
            socket.close()
        }
    }
}
