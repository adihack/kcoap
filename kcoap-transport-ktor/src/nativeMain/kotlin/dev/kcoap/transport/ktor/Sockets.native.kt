@file:OptIn(ExperimentalForeignApi::class)

package dev.kcoap.transport.ktor

import dev.kcoap.log.Logger
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import io.ktor.network.selector.SelectInterest
import io.ktor.network.selector.SelectorManager
import kotlin.concurrent.Volatile
import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.IntVar
import kotlinx.cinterop.UIntVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.convert
import kotlinx.cinterop.get
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.sizeOf
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import platform.posix.ECONNABORTED
import platform.posix.EHOSTDOWN
import platform.posix.EHOSTUNREACH
import platform.posix.EINPROGRESS
import platform.posix.EINTR
import platform.posix.ENETDOWN
import platform.posix.ENETUNREACH
import platform.posix.ENOPROTOOPT
import platform.posix.EOPNOTSUPP
import platform.posix.EPROTO
import platform.posix.FD_SETSIZE
import platform.posix.IPPROTO_IPV6
import platform.posix.IPPROTO_TCP
import platform.posix.IPV6_V6ONLY
import platform.posix.SHUT_WR
import platform.posix.SOCK_DGRAM
import platform.posix.SOCK_STREAM
import platform.posix.SOL_SOCKET
import platform.posix.SO_ERROR
import platform.posix.SO_RCVBUF
import platform.posix.SO_REUSEADDR
import platform.posix.TCP_NODELAY
import platform.posix.accept
import platform.posix.bind
import platform.posix.close
import platform.posix.connect
import platform.posix.errno
import platform.posix.getsockname
import platform.posix.getsockopt
import platform.posix.listen
import platform.posix.pipe
import platform.posix.recv
import platform.posix.recvfrom
import platform.posix.send
import platform.posix.sendto
import platform.posix.shutdown

/**
 * The selector waits on a pipe of its own too, by which other threads wake it, and ends the process when that is out
 * of its reach. Whether it will be shows in a pipe opened just before.
 */
internal actual fun openSelector(): SelectorManager = memScoped {
    val pipe = allocArray<IntVar>(2)
    if (pipe(pipe) != 0) throw socketError("pipe")
    close(pipe[0])
    close(pipe[1])
    if (pipe[1] >= FD_SETSIZE) throw DescriptorLimitException(pipe[1])
    SelectorManager(Dispatchers.IO)
}

internal actual suspend fun bindUdpSocket(
    address: SocketAddress,
    selector: SelectorManager,
    receiveBufferSize: Int?,
): UdpSocket =
    usingSocket(address, SOCK_DGRAM, selector) { socket ->
        // Linux gives as much as it may, Darwin refuses what is more than that: the socket works with its default too.
        receiveBufferSize?.let { setOption(socket.descriptor, SOL_SOCKET, SO_RCVBUF, it) }
        bindTo(socket.descriptor, address)
        PosixUdpSocket(socket, localAddress(socket.descriptor))
    }

internal actual suspend fun bindTcpServerSocket(address: SocketAddress, selector: SelectorManager, log: Logger): TcpServerSocket =
    usingSocket(address, SOCK_STREAM, selector) { socket ->
        // Else a listener that restarts cannot bind its port for about a minute, while connections of the last one
        // are in TIME_WAIT. A port that another socket listens on stays taken.
        if (setOption(socket.descriptor, SOL_SOCKET, SO_REUSEADDR, 1) != 0) throw socketError("setsockopt")
        bindTo(socket.descriptor, address)
        if (listen(socket.descriptor, BACKLOG) != 0) throw socketError("listen")
        PosixTcpServerSocket(socket, localAddress(socket.descriptor), selector, log)
    }

internal actual suspend fun connectTcp(
    address: SocketAddress,
    peer: Endpoint.Tcp,
    selector: SelectorManager,
    onReleased: () -> Unit,
): ByteStreamConnection =
    usingSocket(address, SOCK_STREAM, selector) { socket ->
        var isConnecting = false
        socket.whenReady(SelectInterest.CONNECT) { descriptor ->
            if (isConnecting) {
                connected(descriptor)
            } else {
                isConnecting = true
                startConnecting(descriptor, address)
            }
        }
        PosixTcpConnection(socket, peer, onReleased)
    }

/** Connections that wait to be accepted, as many as ktor lets wait on the JVM; the system may lower it. */
private const val BACKLOG = 511

/** What [use] makes of a new socket for addresses of [address]'s family, which is closed if that fails. */
private suspend fun <T> usingSocket(address: SocketAddress, type: Int, selector: SelectorManager, use: suspend (PosixSocket) -> T): T {
    val socket = PosixSocket.open(address.ip.family, type, selector)
    try {
        return use(socket)
    } catch (e: Throwable) {
        socket.close()
        throw e
    }
}

private fun bindTo(descriptor: Int, address: SocketAddress): Unit = address.useSockaddr { pointer, length ->
    // So that :: serves IPv4 too where the system would have it otherwise (Linux: net.ipv6.bindv6only), as on the JVM.
    if (address.ip.isIpv6 && setOption(descriptor, IPPROTO_IPV6, IPV6_V6ONLY, 0) != 0) throw socketError("setsockopt")
    if (bind(descriptor, pointer, length) != 0) throw socketError("bind")
}

private fun localAddress(descriptor: Int): SocketAddress = withSockaddr { pointer, length ->
    if (getsockname(descriptor, pointer, length) != 0) throw socketError("getsockname")
}.second ?: throw IOException("The socket has no IP address")

/** Null while the connection is being made, which is the usual case. */
private fun startConnecting(descriptor: Int, address: SocketAddress): Unit? = address.useSockaddr { pointer, length ->
    when {
        connect(descriptor, pointer, length) == 0 -> Unit
        // An interrupted connect goes on by itself too (POSIX).
        errno == EINPROGRESS || errno == EINTR -> null
        else -> throw socketError("connect")
    }
}

/** How the attempt ended that the socket was waiting for. */
private fun connected(descriptor: Int) = memScoped {
    val error = alloc<IntVar>()
    val length = alloc<UIntVar> { value = sizeOf<IntVar>().convert() }
    if (getsockopt(descriptor, SOL_SOCKET, SO_ERROR, error.ptr, length.ptr) != 0) throw socketError("getsockopt")
    if (error.value != 0) throw socketError("connect", error.value)
}

private class PosixUdpSocket(private val socket: PosixSocket, override val local: SocketAddress) : UdpSocket {
    /** Any datagram fits. Used under the socket's lock only. */
    private val buffer = ByteArray(65536)

    override suspend fun send(datagram: ByteArray, to: SocketAddress) {
        val address = if (to.ip.isIpv6 == local.ip.isIpv6) to else SocketAddress(to.ip.mappedToIpv6(), to.port)
        socket.whenReady(SelectInterest.WRITE) { descriptor ->
            address.useSockaddr { pointer, length ->
                datagram.withPointer { data -> sendto(descriptor, data, datagram.size.convert(), SEND_FLAGS, pointer, length).orWouldBlock("sendto") }
            }
        }
    }

    /** An IPv4 address as an IPv6 socket reaches it (RFC 4291 §2.5.5.2). */
    private fun IpAddress.mappedToIpv6() = IpAddress(ByteArray(10) + byteArrayOf(-1, -1) + bytes)

    override suspend fun receive(): ReceivedDatagram = socket.whenReady(SelectInterest.READ) { descriptor ->
        val (size, from) = withSockaddr { pointer, length ->
            buffer.usePinned { recvfrom(descriptor, it.addressOf(0), buffer.size.convert(), 0, pointer, length).orWouldBlock("recvfrom") }
        }
        // 0 is an empty datagram, not the end: a UDP socket has none.
        if (size == null || from == null) null else ReceivedDatagram(from, buffer.copyOf(size.toInt()))
    }

    override suspend fun close() = socket.close()
}

private class PosixTcpServerSocket(
    private val socket: PosixSocket,
    override val local: SocketAddress,
    private val selector: SelectorManager,
    private val log: Logger,
) : TcpServerSocket {
    private var isAtLimit = false

    override suspend fun accept(peer: (SocketAddress) -> Endpoint.Tcp, onReleased: () -> Unit): ByteStreamConnection {
        while (true) {
            val (descriptor, from) = socket.whenReady(SelectInterest.ACCEPT, ::acceptNow)
            if (descriptor < 0) continue
            val accepted = try {
                PosixSocket.adopt(descriptor, selector)
            } catch (e: DescriptorLimitException) {
                // Once for each time it is reached: how often clients connect is up to them.
                if (!isAtLimit) log.warn { "Refusing connections. ${e.message}" }
                isAtLimit = true
                continue
            } catch (e: IOException) {
                log.debug { "An accepted connection failed: ${e.message}" }
                continue
            }
            isAtLimit = false
            // Darwin accepts a connection that its peer has reset already, without an address.
            if (from == null) accepted.close() else return PosixTcpConnection(accepted, peer(from), onReleased)
        }
    }

    /**
     * An accepted descriptor and its peer; the descriptor -1 for a connection that broke first, whose error accept
     * returns, and which accept(2) says to pass over; null when none is waiting.
     */
    private fun acceptNow(descriptor: Int): Pair<Int, SocketAddress?>? {
        val (accepted, from) = withSockaddr { pointer, length -> accept(descriptor, pointer, length) to errno }
        val (result, error) = accepted
        return when {
            result >= 0 -> result to from
            error in BROKEN_CONNECTION -> -1 to null
            else -> {
                result.toLong().orWouldBlock("accept", error)
                null
            }
        }
    }

    override suspend fun close() = socket.close()

    private companion object {
        val BROKEN_CONNECTION = setOf(
            ECONNABORTED, EPROTO, ENOPROTOOPT, EHOSTDOWN, EHOSTUNREACH, ENETDOWN, ENETUNREACH, EOPNOTSUPP,
        )
    }
}

/** A TCP connection whose bytes go from the caller's arrays to the system's buffers and back, with none between. */
private class PosixTcpConnection(
    private val socket: PosixSocket,
    override val remote: Endpoint,
    private val onReleased: () -> Unit,
) : ByteStreamConnection {
    /** A message is written in one piece, however many calls that takes. */
    private val writeLock = Mutex()

    @Volatile
    private var hasWritten = false

    init {
        // Small messages, often a request at a time: Nagle's algorithm would only add latency. Darwin fails this for
        // a connection its peer has reset; the first read then reports the end.
        setOption(socket.descriptor, IPPROTO_TCP, TCP_NODELAY, 1)
    }

    override val peerIdentity: PeerIdentity get() = PeerIdentity.None

    override suspend fun read(into: ByteArray, offset: Int, length: Int): Int {
        if (length == 0) return 0
        val count = try {
            socket.whenReady(SelectInterest.READ) { descriptor ->
                into.usePinned { recv(descriptor, it.addressOf(offset), length.convert(), 0).orWouldBlock("recv") }
            }
        } catch (e: IOException) {
            if (socket.isClosed) return -1
            throw e
        }
        return if (count == 0L) -1 else count.toInt()
    }

    override suspend fun write(bytes: ByteArray): Unit = writeLock.withLock {
        hasWritten = true
        var written = 0
        while (written < bytes.size) {
            written += socket.whenReady(SelectInterest.WRITE) { descriptor ->
                bytes.usePinned { send(descriptor, it.addressOf(written), (bytes.size - written).convert(), SEND_FLAGS).orWouldBlock("send") }
            }.toInt()
        }
    }

    /** The system still delivers what [write] has written, also after this, unless the peer makes it reset the connection. */
    override suspend fun close(): Unit = withContext(NonCancellable) {
        try {
            if (hasWritten) withTimeoutOrNull(PEER_END_TIMEOUT) { endStream() }
        } catch (e: IOException) {
            // The peer has gone, or another caller has closed the socket.
        }
        socket.close()
        onReleased()
    }

    /** Ends this side of the stream and reads until the peer has ended its own. */
    private suspend fun endStream() {
        var isEnded = false
        val scratch = ByteArray(8192)
        do {
            val count = socket.whenReady(SelectInterest.READ) { descriptor ->
                if (!isEnded) shutdown(descriptor, SHUT_WR)
                isEnded = true
                scratch.usePinned { recv(descriptor, it.addressOf(0), scratch.size.convert(), 0).orWouldBlock("recv") }
            }
        } while (count > 0)
    }

    override fun toString(): String = "KtorTcpConnection($remote)"
}

/** A pointer to the bytes of this array, which may be empty; an empty one has no element to point to. */
private inline fun <T> ByteArray.withPointer(block: (CPointer<ByteVar>) -> T): T =
    (if (isEmpty()) ByteArray(1) else this).usePinned { block(it.addressOf(0)) }
