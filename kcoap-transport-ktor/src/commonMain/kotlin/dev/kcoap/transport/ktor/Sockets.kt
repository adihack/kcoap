package dev.kcoap.transport.ktor

import dev.kcoap.log.Logger
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Endpoint
import io.ktor.network.selector.SelectorManager
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.io.IOException

// What the transports need of a platform's sockets: ktor-network's on the JVM, the operating system's on the
// native targets (PosixSocket.kt says why). Both wait on a ktor selector.

/** A datagram as it arrived, which may be empty. */
internal class ReceivedDatagram(val from: SocketAddress, val bytes: ByteArray)

internal interface UdpSocket {
    val local: SocketAddress

    /** Sends to an IPv6 address only if [local] is one; to an IPv4 address in any case. */
    suspend fun send(datagram: ByteArray, to: SocketAddress)

    /** @throws kotlinx.io.IOException once the socket is closed, or when it fails. */
    suspend fun receive(): ReceivedDatagram

    /** Idempotent. */
    suspend fun close()
}

internal interface TcpServerSocket {
    val local: SocketAddress

    /**
     * The next connection; [peer] names its other side. One that breaks before it is accepted is passed over. It
     * calls [onReleased] when it is closed and needs the selector no more, perhaps more than once.
     *
     * @throws kotlinx.io.IOException once the socket is closed, or when it fails.
     */
    suspend fun accept(peer: (SocketAddress) -> Endpoint.Tcp, onReleased: () -> Unit): ByteStreamConnection

    /** Idempotent. */
    suspend fun close()
}

/**
 * A selector of a transport's own, on a thread of its own.
 *
 * @throws kotlinx.io.IOException on a native target when the process has too many sockets and files open.
 */
internal expect fun openSelector(): SelectorManager

/**
 * What a selector of its own runs on. ktor's selector occupies a thread while a socket waits, on the JVM for half a
 * second at a time, natively until a datagram comes. On `Dispatchers.IO` itself, 64 of them take every thread, and
 * nothing in the process that needs one runs any more: no other transport, and nothing of the application. A view of it
 * has threads beyond those 64.
 */
internal fun selectorDispatcher(): CoroutineDispatcher = Dispatchers.IO.limitedParallelism(1, "kcoap-selector")

/** Runs [bind], whose failure then names [address]: the system says no more than that some address is in use. */
internal inline fun <T> bindingTo(address: SocketAddress, bind: () -> T): T = try {
    bind()
} catch (e: IOException) {
    throw IOException("Cannot bind a socket to $address: ${e.message}", e)
}

/** Binds a UDP socket to [address], after asking for [receiveBufferSize] bytes (SO_RCVBUF) unless it is null. */
internal expect suspend fun bindUdpSocket(
    address: SocketAddress,
    selector: SelectorManager,
    receiveBufferSize: Int?,
): UdpSocket

/** Binds a TCP socket to [address] and listens. */
internal expect suspend fun bindTcpServerSocket(address: SocketAddress, selector: SelectorManager, log: Logger): TcpServerSocket

/**
 * How long a TCP connection that this side closes waits for its peer to end the stream too, and takes what it still
 * sends. A system answers bytes that come for a closed socket, or that nobody had read, with a reset, and that costs the
 * peer what it had not received yet: often the last message, with the reason for the close. A peer needs a round trip.
 */
internal val PEER_END_TIMEOUT = 1.seconds

/**
 * Opens a TCP connection to [address], which is an address of [peer]. It calls [onReleased] when it is closed and
 * needs [selector] no more, perhaps more than once.
 */
internal expect suspend fun connectTcp(
    address: SocketAddress,
    peer: Endpoint.Tcp,
    selector: SelectorManager,
    onReleased: () -> Unit,
): ByteStreamConnection
