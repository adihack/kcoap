package dev.kcoap.transport.ktor

import dev.kcoap.log.Logger
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import io.ktor.network.selector.InterestSuspensionsMap
import io.ktor.network.selector.SelectInterest
import io.ktor.network.selector.Selectable
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.BoundDatagramSocket
import io.ktor.network.sockets.Datagram
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.ServerSocket
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.toJavaAddress
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.join
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import java.io.IOException
import java.net.StandardSocketOptions
import java.nio.ByteBuffer
import java.nio.channels.ClosedSelectorException
import java.nio.channels.Pipe
import java.nio.channels.SocketChannel
import kotlin.concurrent.Volatile
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.ClosedReceiveChannelException
import kotlinx.coroutines.channels.ClosedSendChannelException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.Buffer
import kotlinx.io.readByteArray

internal actual fun openSelector(): SelectorManager = SelectorManager(selectorDispatcher())

internal actual suspend fun bindUdpSocket(
    address: SocketAddress,
    selector: SelectorManager,
    receiveBufferSize: Int?,
): UdpSocket {
    val socket = aSocket(selector).udp().bind(address.toKtor()) {
        receiveBufferSize?.let { this.receiveBufferSize = it }
    }
    return KtorUdpSocket(socket, selector)
}

internal actual suspend fun bindTcpServerSocket(address: SocketAddress, selector: SelectorManager, log: Logger): TcpServerSocket =
    // The JDK sets SO_REUSEADDR where it lets a listener restart, and not on Windows, where it lets others in.
    KtorTcpServerSocket(aSocket(selector).tcp().bind(address.toKtor()), selector)

internal actual suspend fun connectTcp(
    address: SocketAddress,
    peer: Endpoint.Tcp,
    selector: SelectorManager,
    onReleased: () -> Unit,
): ByteStreamConnection {
    var opened: Socket? = null
    try {
        // Not on the caller's thread: an app's is often Android's main thread, which may not even begin to connect.
        val socket = withContext(Dispatchers.IO) {
            // Small messages, often a request at a time: Nagle's algorithm would only add latency.
            asFailure { aSocket(selector).tcp().connect(address.toKtor()) { noDelay = true } }.also { opened = it }
        }
        return KtorTcpConnection(socket, peer, selector, onReleased)
    } catch (e: CancellationException) {
        // The caller was cancelled while the connection was on its way back to its thread.
        opened?.close()
        throw e
    }
}

/** With the interface by its index, which the JDK takes as it is; it would look a name up among the interfaces. */
private fun SocketAddress.toKtor() = InetSocketAddress(if (ip.scopeId == 0) ip.literal else "${ip.literal}%${ip.scopeId}", port)

/** The raw address, never a name from a reverse lookup, which `hostname` may ask DNS for. */
private fun socketAddressOf(address: io.ktor.network.sockets.SocketAddress): SocketAddress =
    (address.toJavaAddress() as java.net.InetSocketAddress).let { SocketAddress(ipAddressOf(it.address), it.port) }

private class KtorUdpSocket(
    private val socket: BoundDatagramSocket,
    private val selector: SelectorManager,
) : UdpSocket {
    override val local: SocketAddress = socketAddressOf(socket.localAddress)

    override suspend fun send(datagram: ByteArray, to: SocketAddress) {
        asFailure { socket.send(Datagram(Buffer().apply { write(datagram) }, to.toKtor())) }
    }

    override suspend fun receive(): ReceivedDatagram {
        val datagram = asFailure { socket.receive() }
        return ReceivedDatagram(socketAddressOf(datagram.address), datagram.packet.readByteArray())
    }

    override suspend fun close() {
        socket.close()
        awaitReleaseOf(socket, selector)
    }
}

private class KtorTcpServerSocket(private val socket: ServerSocket, private val selector: SelectorManager) : TcpServerSocket {
    override val local: SocketAddress = socketAddressOf(socket.localAddress)

    override suspend fun accept(peer: (SocketAddress) -> Endpoint.Tcp, onReleased: () -> Unit): ByteStreamConnection {
        val accepted = asFailure {
            try {
                socket.accept()
            } catch (e: CancellationException) {
                // It stays registered with the selector otherwise, which takes one at a time.
                (socket as? Selectable)?.suspensions?.removeSuspension(SelectInterest.ACCEPT)
                throw e
            }
        }
        return KtorTcpConnection(accepted, peer(socketAddressOf(accepted.remoteAddress)), selector, onReleased)
    }

    override suspend fun close() {
        socket.close()
        awaitReleaseOf(socket, selector)
    }
}

/**
 * Waits until the descriptor of [socket], which ktor was told to close, is free, and so its port. ktor may still be closing
 * it on another thread. And the JDK keeps the descriptor until the channel is out of [selector], which closes it right
 * after it has dropped the channel; nothing tells when it has but its next round. Only a selector that no longer runs takes
 * longer than a second, and never more than two.
 * It waits in a cancelled coroutine too, where `finally` blocks run: the transport closes its own selector afterwards.
 */
private suspend fun awaitReleaseOf(socket: Any, selector: SelectorManager): Unit = withContext(NonCancellable) {
    val channel = (socket as? Selectable)?.channel ?: return@withContext
    try {
        channel.close() // returns when another thread that closes it has done so
    } catch (e: IOException) {
        // The descriptor is gone all the same.
    }
    if (dropClosedChannels(selector)) return@withContext
    // The selector is closed, or there was no pipe to ask it with. Then this has to do.
    withTimeoutOrNull(1.seconds) {
        while (channel.isRegistered) delay(1.milliseconds)
        delay(2.milliseconds)
    }
}

/**
 * A ktor TCP socket as a [ByteStreamConnection]: writes and flushes every message. [onReleased] is called once the
 * socket is closed and needs [selector] no more.
 */
private class KtorTcpConnection(
    private val socket: Socket,
    override val remote: Endpoint,
    private val selector: SelectorManager,
    private val onReleased: () -> Unit,
) : ByteStreamConnection {
    private val input = socket.openReadChannel()
    private val output = ByteChannel()
    private val writer = socket.attachForWriting(output)
    private val writeLock = Mutex()

    @Volatile
    private var isClosed = false

    @Volatile
    private var hasWritten = false

    override val peerIdentity: PeerIdentity get() = PeerIdentity.None

    private val closing = Closing {
        try {
            val isFlushed = withTimeoutOrNull(LINGER_TIMEOUT) { flush() } != null
            if (isFlushed && hasWritten) withTimeoutOrNull(PEER_END_TIMEOUT) { awaitPeerEnd() }
            if (!isFlushed || withTimeoutOrNull(LINGER_TIMEOUT) { closeSocket() } == null) reset()
        } finally {
            onReleased()
        }
    }

    override suspend fun read(into: ByteArray, offset: Int, length: Int): Int = try {
        asFailure {
            val count = input.readAvailable(into, offset, length)
            // ktor returns the end also when the connection failed before this call, by a reset for example.
            if (count < 0) input.closedCause?.let { throw it }
            count
        }
    } catch (e: IOException) {
        if (isClosed) -1 else throw e
    }

    /** All of [bytes] are in ktor's buffer before this suspends, so one that is cancelled leaves no part of a message out. */
    override suspend fun write(bytes: ByteArray) {
        writeLock.withLock {
            hasWritten = true
            asFailure {
                output.writeFully(bytes)
                output.flush()
            }
        }
    }

    /**
     * Returns once the peer has taken what was written, or after [LINGER_TIMEOUT]: the connection is reset then, and
     * what it had not taken is dropped.
     */
    override suspend fun close() {
        isClosed = true
        closing.await()
    }

    private suspend fun flush() {
        try {
            // After a message that is being written: ktor's buffer is not made for two that fill and empty it at once.
            writeLock.withLock { asFailure { output.flushAndClose() } }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // The peer may have gone already; the socket closes anyway.
        }
        // ktor's coroutine goes on writing when the calls above have returned, and ends the stream after it.
        writer.join()
    }

    private suspend fun closeSocket() {
        socket.close()
        socket.socketContext.join()
    }

    /**
     * Reads until the peer has ended its side of the stream; ktor ended this one after the last byte. It looks again and
     * again, since a socket has room for one that waits to read, and that is ktor's own coroutine. Once that one has
     * seen the end, this does, too.
     */
    private suspend fun awaitPeerEnd() {
        val channel = (socket as? Selectable)?.channel as? SocketChannel ?: return
        val scratch = ByteArray(8192)
        var pause = 1.milliseconds
        try {
            while (true) {
                // Wrapped each time, since the clear() that ByteBuffer has of its own since Java 9 is missing on Android 8.
                val count = channel.read(ByteBuffer.wrap(scratch))
                if (count < 0) return
                if (count > 0) {
                    currentCoroutineContext().ensureActive()
                } else {
                    delay(pause)
                    pause = minOf(pause * 2, 50.milliseconds)
                }
            }
        } catch (e: IOException) {
            // The peer has reset the connection.
        }
    }

    /** Closes the socket whatever is left to write, and has the system drop that too. */
    private suspend fun reset() {
        try {
            val channel = (socket as? Selectable)?.channel as? SocketChannel
            channel?.setOption(StandardSocketOptions.SO_LINGER, 0)
            // Before ktor's coroutines end the stream, as they do when they are cancelled: after that Windows resets nothing
            // and goes on sending what it has queued.
            channel?.close()
        } catch (e: IOException) {
            // Closed meanwhile.
        }
        // In this order: ktor closes the channel when its coroutines end only if it was told to close before.
        socket.close()
        socket.socketContext.cancel()
        socket.socketContext.join()
        // Until then the system still sends, should the peer read again.
        awaitReleaseOf(socket, selector)
    }

    override fun toString(): String = "KtorTcpConnection($remote)"

    private companion object {
        val LINGER_TIMEOUT = 5.seconds
    }
}

/**
 * Makes [selector] drop the channels that were closed. ktor's does so when it next waits, and it does not wait while no
 * socket of its own has anything to wait for: that of a client whose last connection was reset, for one. So it gets a
 * channel to wait for that is ready at once, one end of a pipe. Once it has found that ready, it has closed the
 * descriptors of the others, too. Returns whether it has.
 */
private suspend fun dropClosedChannels(selector: SelectorManager): Boolean {
    val pipe = try {
        Pipe.open()
    } catch (e: IOException) {
        // No descriptor is left for it, which is when connections that hold one are reset. The channels go with the
        // selector's next wait.
        return false
    }
    val writable = WritableEnd(pipe.sink().apply { configureBlocking(false) })
    return try {
        withTimeoutOrNull(1.seconds) { selector.select(writable, SelectInterest.WRITE) } != null
    } catch (e: Exception) {
        false // The selector is closed, and drops them all.
    } finally {
        pipe.source().close()
        writable.close()
        selector.notifyClosed(writable)
    }
}

private class WritableEnd(override val channel: Pipe.SinkChannel) : Selectable {
    override val suspensions = InterestSuspensionsMap()
    override val isClosed: Boolean get() = !channel.isOpen
    override val interestedOps: Int get() = SelectInterest.WRITE.flag

    override fun interestOp(interest: SelectInterest, state: Boolean): Unit = Unit

    override fun close() = channel.close()

    override fun dispose() = close()
}

/**
 * Runs a call into ktor, which reports a closed selector or socket in several ways, one of them a
 * `CancellationException`. The coroutines of the CoAP endpoint would take that for their own cancellation and end
 * without a word; only the caller's own passes as one, and all others are an [IOException].
 */
private suspend inline fun <T> asFailure(call: () -> T): T = try {
    call()
} catch (e: CancellationException) {
    currentCoroutineContext().ensureActive()
    throw closed(e)
} catch (e: ClosedSelectorException) {
    throw closed(e)
} catch (e: ClosedSendChannelException) {
    throw closed(e)
} catch (e: ClosedReceiveChannelException) {
    throw closed(e)
}

private fun closed(cause: Exception) = IOException("The socket or its selector is closed", cause)
