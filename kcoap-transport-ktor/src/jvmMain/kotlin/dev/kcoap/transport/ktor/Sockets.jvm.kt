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
import io.ktor.network.sockets.openWriteChannel
import io.ktor.network.sockets.toJavaAddress
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import java.io.IOException
import java.net.StandardSocketOptions
import java.nio.channels.ClosedSelectorException
import java.nio.channels.Pipe
import java.nio.channels.SocketChannel
import kotlin.concurrent.Volatile
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.ClosedReceiveChannelException
import kotlinx.coroutines.channels.ClosedSendChannelException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.Buffer
import kotlinx.io.readByteArray

internal actual fun openSelector(): SelectorManager = SelectorManager(Dispatchers.IO)

internal actual suspend fun bindUdpSocket(address: SocketAddress, selector: SelectorManager): UdpSocket =
    KtorUdpSocket(aSocket(selector).udp().bind(address.toKtor()))

internal actual suspend fun bindTcpServerSocket(address: SocketAddress, selector: SelectorManager, log: Logger): TcpServerSocket =
    // The JDK sets SO_REUSEADDR where it lets a listener restart, and not on Windows, where it lets others in.
    KtorTcpServerSocket(aSocket(selector).tcp().bind(address.toKtor()), selector)

internal actual suspend fun connectTcp(
    address: SocketAddress,
    peer: Endpoint.Tcp,
    selector: SelectorManager,
    onReleased: () -> Unit,
): ByteStreamConnection = KtorTcpConnection(openTcpSocket(address, selector), peer, PeerIdentity.None, selector, onReleased)

/** A ktor socket connected to [address], which TLS runs on too. */
internal suspend fun openTcpSocket(address: SocketAddress, selector: SelectorManager): Socket =
    // Small messages, often a request at a time: Nagle's algorithm would only add latency.
    asFailure { aSocket(selector).tcp().connect(address.toKtor()) { noDelay = true } }

/** With the interface by its index, which the JDK takes as it is; it would look a name up among the interfaces. */
private fun SocketAddress.toKtor() = InetSocketAddress(if (ip.scopeId == 0) ip.literal else "${ip.literal}%${ip.scopeId}", port)

/** The raw address, never a name from a reverse lookup, which `hostname` may ask DNS for. */
private fun socketAddressOf(address: io.ktor.network.sockets.SocketAddress): SocketAddress =
    (address.toJavaAddress() as java.net.InetSocketAddress).let { SocketAddress(ipAddressOf(it.address), it.port) }

private class KtorUdpSocket(private val socket: BoundDatagramSocket) : UdpSocket {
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
        awaitReleaseOf(socket)
    }
}

private class KtorTcpServerSocket(private val socket: ServerSocket, private val selector: SelectorManager) : TcpServerSocket {
    override val local: SocketAddress = socketAddressOf(socket.localAddress)

    override suspend fun accept(peer: (SocketAddress) -> Endpoint.Tcp, onReleased: () -> Unit): ByteStreamConnection {
        val accepted = asFailure { socket.accept() }
        return KtorTcpConnection(accepted, peer(socketAddressOf(accepted.remoteAddress)), PeerIdentity.None, selector, onReleased)
    }

    override suspend fun close() {
        socket.close()
        awaitReleaseOf(socket)
    }
}

/**
 * Waits until the descriptor of [socket], which is closed, is free, and so its port. The JDK keeps it until the channel is
 * out of ktor's selector, which drops it between two of its waits. Only a selector that no longer runs takes longer than a second.
 * It waits in a cancelled coroutine too, where `finally` blocks run: the transport closes its own selector afterwards.
 */
private suspend fun awaitReleaseOf(socket: Any): Unit = withContext(NonCancellable) {
    val channel = (socket as? Selectable)?.channel ?: return@withContext
    withTimeoutOrNull(1.seconds) {
        while (channel.isOpen || channel.isRegistered) delay(1.milliseconds)
        // The selector closes the descriptor right after it has dropped the channel, and nothing tells when it has.
        delay(2.milliseconds)
    }
}

/**
 * A ktor TCP socket, or its TLS over one, as a [ByteStreamConnection]: writes and flushes every message. [onReleased]
 * is called once the socket is closed and needs its selector no more.
 */
internal class KtorTcpConnection(
    private val socket: Socket,
    override val remote: Endpoint,
    override val peerIdentity: PeerIdentity,
    private val selector: SelectorManager,
    private val onReleased: () -> Unit = {},
) : ByteStreamConnection {
    private val input = socket.openReadChannel()
    private val output = socket.openWriteChannel(autoFlush = false)
    private val writeLock = Mutex()

    @Volatile
    private var isClosed = false

    /** Begins with the first [close], and goes on when its caller leaves. */
    private val closing: Job by lazy {
        CLOSES.launch {
            try {
                if (withTimeoutOrNull(LINGER_TIMEOUT) { flushAndClose() } == null) reset()
            } finally {
                onReleased()
            }
        }
    }

    override suspend fun read(into: ByteArray, offset: Int, length: Int): Int = try {
        asFailure { input.readAvailable(into, offset, length) }
    } catch (e: IOException) {
        if (isClosed) -1 else throw e
    }

    /** All of [bytes] are in ktor's buffer before this suspends, so one that is cancelled leaves no part of a message out. */
    override suspend fun write(bytes: ByteArray) {
        writeLock.withLock {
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
        try {
            closing.join()
        } catch (e: CancellationException) {
            // The rest of the caller's clean-up has to run. It meets its cancellation where it next waits.
        }
    }

    private suspend fun flushAndClose() {
        try {
            asFailure { output.flushAndClose() }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // The peer may have gone already; the socket closes anyway.
        }
        socket.close()
        // ktor's coroutine goes on writing when the calls above have returned.
        socket.socketContext.join()
    }

    /** Closes the socket whatever is left to write, and has the system drop that too. */
    private suspend fun reset() {
        try {
            ((socket as? Selectable)?.channel as? SocketChannel)?.setOption(StandardSocketOptions.SO_LINGER, 0)
        } catch (e: IOException) {
            // Closed meanwhile.
        }
        // In this order: ktor closes the channel when its coroutines end only if it was told to close before.
        socket.close()
        socket.socketContext.cancel()
        socket.socketContext.join()
        // Until then the system still sends, should the peer read again.
        dropClosedChannels(selector)
        awaitReleaseOf(socket)
    }

    override fun toString(): String = "KtorTcpConnection($remote)"

    private companion object {
        /** Outlives the endpoint that closes the connection. */
        val CLOSES = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        val LINGER_TIMEOUT = 5.seconds
    }
}

/**
 * Makes [selector] drop the channels that were closed. ktor's does so when it next waits, and it does not wait while no
 * socket of its own has anything to wait for: that of a client whose last connection was reset, for one. So it gets a
 * channel to wait for that is ready at once, one end of a pipe.
 */
private suspend fun dropClosedChannels(selector: SelectorManager) {
    val pipe = Pipe.open()
    val writable = WritableEnd(pipe.sink().apply { configureBlocking(false) })
    try {
        withTimeoutOrNull(1.seconds) { selector.select(writable, SelectInterest.WRITE) }
    } catch (e: Exception) {
        // The selector is closed, and has dropped them all.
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
