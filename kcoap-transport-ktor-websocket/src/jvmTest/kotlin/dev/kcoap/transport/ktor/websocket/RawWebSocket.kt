package dev.kcoap.transport.ktor.websocket

import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import java.io.DataInputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI

/** A WebSocket client written by hand on a plain socket, which sends what no library would and reads only when told to. */
internal class RawWebSocket(server: Endpoint.WebSocket) : AutoCloseable {
    private val uri = URI(server.uri)

    // A small receive buffer, so that a client that does not read is felt soon.
    private val socket = Socket().apply {
        receiveBufferSize = 4096
        connect(InetSocketAddress(uri.host, uri.port))
    }
    val input = DataInputStream(socket.getInputStream())

    init {
        write(
            """
            GET ${uri.path} HTTP/1.1
            Host: ${uri.host}:${uri.port}
            Upgrade: websocket
            Connection: Upgrade
            Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
            Sec-WebSocket-Version: 13
            Sec-WebSocket-Protocol: ${CoapScheme.WEBSOCKET_SUBPROTOCOL}
            """.trimIndent().replace("\n", "\r\n").plus("\r\n\r\n").encodeToByteArray(),
        )
        val response = StringBuilder()
        while (!response.endsWith("\r\n\r\n")) response.append(input.readByte().toInt().toChar())
        check(response.startsWith("HTTP/1.1 101")) { response }
    }

    fun write(bytes: ByteArray) {
        socket.getOutputStream().write(bytes)
    }

    /** RFC 6455 §5.2: a masked binary frame; the mask of zeros leaves [message] as it is. */
    fun frame(message: ByteArray): ByteArray {
        require(message.size < 126)
        return byteArrayOf(0x82.toByte(), (0x80 or message.size).toByte(), 0, 0, 0, 0) + message
    }

    /** Ends the TCP connection with a reset, as a peer that lost its state does. */
    fun reset() {
        socket.setSoLinger(true, 0)
        socket.close()
    }

    override fun close(): Unit = socket.close()
}
