package dev.kcoap.load

import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import java.io.IOException
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.concurrent.thread
import kotlinx.coroutines.channels.Channel

/**
 * UDP sockets for thousands of devices in one process. ktor holds a buffer of 64 KB outside the heap for every UDP socket
 * that waits for a datagram, which is little for a server or a device and 640 MB for ten thousand of them; here all share
 * one thread and one buffer.
 */
class ManySockets : AutoCloseable {
    private val selector = Selector.open()
    private val new = ConcurrentLinkedQueue<Socket>()

    @Volatile
    private var isRunning = true
    private val reader = thread(name = "many-sockets", isDaemon = true) { read() }

    fun bind(): DatagramTransport = Socket().also {
        new += it
        selector.wakeup()
    }

    private fun read() {
        val buffer = ByteBuffer.allocateDirect(65535)
        while (isRunning) {
            selector.select()
            while (true) {
                val socket = new.poll() ?: break
                if (socket.channel.isOpen) socket.channel.register(selector, SelectionKey.OP_READ, socket)
            }
            val keys = selector.selectedKeys()
            keys.forEach { key -> if (key.isValid) (key.attachment() as Socket).readInto(buffer) }
            keys.clear()
        }
        selector.close()
    }

    override fun close() {
        isRunning = false
        selector.wakeup()
        reader.join()
    }

    private class Socket : DatagramTransport {
        val channel: DatagramChannel = DatagramChannel.open().apply {
            configureBlocking(false)
            bind(InetSocketAddress("127.0.0.1", 0))
        }
        private val arrived = Channel<DatagramEvent>(QUEUE)
        override val maxDatagramSize: Int get() = 1152

        override suspend fun send(to: Endpoint, datagram: ByteArray) {
            to as Endpoint.Udp
            channel.send(ByteBuffer.wrap(datagram), InetSocketAddress(to.host, to.port))
        }

        override suspend fun receive(): DatagramEvent =
            arrived.receiveCatching().getOrNull() ?: throw IOException("Closed")

        /** What finds the queue full is lost, as in the system's own buffer. */
        fun readInto(buffer: ByteBuffer) {
            try {
                while (true) {
                    buffer.clear()
                    val from = channel.receive(buffer) as InetSocketAddress? ?: return
                    buffer.flip()
                    val bytes = ByteArray(buffer.remaining()).also(buffer::get)
                    arrived.trySend(DatagramEvent.Received(Endpoint.Udp(from.address.hostAddress, from.port), bytes))
                }
            } catch (_: IOException) {
                arrived.close()
            }
        }

        override suspend fun close() {
            channel.close()
            arrived.close()
        }
    }

    private companion object {
        const val QUEUE = 64
    }
}
