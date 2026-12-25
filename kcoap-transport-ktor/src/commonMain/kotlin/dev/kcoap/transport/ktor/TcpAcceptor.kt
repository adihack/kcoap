package dev.kcoap.transport.ktor

import dev.kcoap.log.Logger
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Endpoint
import io.ktor.network.selector.SelectorManager
import kotlin.concurrent.Volatile
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext

/** A TCP server socket with the selector that it and its connections wait on: what every listener is built on. */
internal class TcpAcceptor private constructor(private val server: TcpServerSocket, private val own: SharedSelector?) {
    @Volatile
    private var isClosed = false

    val local: SocketAddress get() = server.local

    /**
     * The next connection, or null once the acceptor is closed; [peer] names its other side.
     *
     * @throws kotlinx.io.IOException when the socket fails.
     */
    suspend fun accept(peer: (SocketAddress) -> Endpoint.Tcp): ByteStreamConnection? {
        // Before the wait, since the selector may close as soon as the acceptor does.
        val use = try {
            own?.use()
        } catch (e: Exception) {
            if (isClosed) return null
            throw e
        }
        val connection = try {
            server.accept(peer) { use?.complete() }
        } catch (e: Throwable) {
            use?.complete()
            if (e is Exception && e !is CancellationException && isClosed) return null
            throw e
        }
        if (!currentCoroutineContext().isActive) {
            // Cancelled as the connection came: the result is dropped, and nobody else would close it.
            withContext(NonCancellable) { connection.close() }
            currentCoroutineContext().ensureActive()
        }
        return connection
    }

    /** Stops accepting and frees the port; the connections stay open. Returns false when it was closed already. */
    suspend fun close(): Boolean {
        if (isClosed) return false
        isClosed = true
        server.close()
        own?.close()
        return true
    }

    companion object {
        /**
         * Binds a socket to [host], an IP address or a name of this host, and [port]. It waits on [selector], or on one
         * of its own, which is closed when the acceptor and its connections are.
         *
         * @throws IllegalArgumentException for a port out of range.
         * @throws dev.kcoap.coap.stack.CoapException when [host] is a name without an address.
         * @throws kotlinx.io.IOException when the socket cannot be bound.
         */
        suspend fun bind(host: String, port: Int, selector: SelectorManager?, log: Logger): TcpAcceptor {
            require(port in 0..65535) { "Port out of range: $port" }
            val address = SocketAddress(HostLookup().bindAddressOf(host), port)
            val own = if (selector == null) SharedSelector() else null
            try {
                val socket = bindingTo(address) { bindTcpServerSocket(address, selector ?: own!!.manager, log) }
                return TcpAcceptor(socket, own)
            } catch (e: Throwable) {
                own?.close()
                throw e
            }
        }
    }
}
