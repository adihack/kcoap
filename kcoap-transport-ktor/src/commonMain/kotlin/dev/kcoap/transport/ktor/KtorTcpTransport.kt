package dev.kcoap.transport.ktor

import dev.kcoap.coap.stack.CoapException
import dev.kcoap.log.LogTags
import dev.kcoap.log.LoggerFactory
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Connection
import dev.kcoap.transport.ConnectionListener
import dev.kcoap.transport.Connector
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.IpLiteral
import io.ktor.network.selector.SelectorManager
import kotlin.concurrent.Volatile
import kotlinx.coroutines.CancellationException
import kotlinx.io.IOException

/**
 * Opens TCP connections for `coap+tcp` (RFC 8323 §8.1) on every target that has sockets: ktor-network's sockets on
 * the JVM, the operating system's on the native targets. The connection is a plain byte stream; the CoAP endpoint
 * does the framing, the CSM exchange and everything else in common code.
 *
 * ```
 * val client = CoapClient(listOf(KtorTcpConnector()), scope)
 * client.get("coap+tcp://192.0.2.1/sensors/temp")
 * ```
 *
 * @param selector the ktor selector to use, which must stay open as long as the connections; when null, the
 *   connector creates one on `Dispatchers.IO` and closes it when it and its connections are closed.
 * @throws IOException on a native target when it cannot create one, because the process has too many sockets and
 *   files open.
 */
public class KtorTcpConnector(
    selector: SelectorManager? = null,
    loggerFactory: LoggerFactory = LoggerFactory.Global,
) : Connector {
    private val log = loggerFactory.logger(LogTags.TRANSPORT)
    private val own = if (selector == null) SharedSelector() else null
    private val selector: SelectorManager = selector ?: own!!.manager
    private var lookup = HostLookup()

    /** For tests, which look names up themselves. */
    internal constructor(lookup: HostLookup, loggerFactory: LoggerFactory = LoggerFactory.Global) : this(null, loggerFactory) {
        this.lookup = lookup
    }

    override val schemes: Set<CoapScheme> = setOf(CoapScheme.COAP_TCP)

    /**
     * Connects to [peer]. A host name is looked up through the platform's resolver, off the caller's thread, and
     * its addresses are tried in the order that gives until one accepts; one that does not answer within 5 seconds
     * gives way to the next.
     *
     * @throws IllegalArgumentException for anything but a plain (non-TLS) [Endpoint.Tcp].
     * @throws CoapException with [CoapException.Reason.UNRESOLVED_HOST] when the host has no address.
     * @throws IOException for other failures to connect.
     */
    override suspend fun connect(peer: Endpoint): Connection {
        require(peer is Endpoint.Tcp && !peer.usesTls) { "A plain TCP connector cannot reach $peer" }
        val use = own?.use()
        try {
            return lookup.connect(peer.host) { address ->
                val connection = connectTcp(SocketAddress(address, peer.port), peer, selector) { use?.complete() }
                log.debug { "Connected to $peer at $address" }
                connection
            }
        } catch (e: Throwable) {
            use?.complete()
            throw e
        }
    }

    /** Releases the connector's own selector once the connections it opened are closed too; until then they work on. */
    override suspend fun close() {
        own?.close()
    }

    override fun toString(): String = "KtorTcpConnector"
}

/**
 * Accepts TCP connections for `coap+tcp` (RFC 8323 §8.1), on the same sockets as [KtorTcpConnector]. Each accepted
 * peer is an [Endpoint.Tcp] with its address in [IpLiteral] form, a link-local one with its zone, and its own port.
 *
 * ```
 * val server = CoapServer(listOf(KtorTcpListener.bind(port = 5683)), scope) { ... }
 * ```
 */
public class KtorTcpListener private constructor(
    private val server: TcpServerSocket,
    private val owned: SelectorManager?,
    loggerFactory: LoggerFactory,
) : ConnectionListener {
    private val log = loggerFactory.logger(LogTags.TRANSPORT)

    @Volatile
    private var isClosed = false

    override val scheme: CoapScheme get() = CoapScheme.COAP_TCP

    /** The address and port the listener is bound to. */
    public val localEndpoint: Endpoint.Tcp = endpointOf(server.local)

    /**
     * The next connection, or null once the listener is closed. A connection that breaks before it is accepted is
     * passed over. On the native targets one is closed at once while the process has so many sockets and files open
     * that its descriptor is 1024 or more, which ktor's selector there cannot serve; the log says so.
     *
     * @throws IOException when the socket fails, for example because the process may open no more descriptors.
     */
    override suspend fun accept(): Connection? {
        val connection = try {
            server.accept(::endpointOf)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (isClosed) return null
            throw e
        }
        log.debug { "Accepted a connection from ${connection.remote}" }
        return connection
    }

    override suspend fun close() {
        if (isClosed) return
        isClosed = true
        server.close()
        owned?.close()
        log.info { "Closed TCP listener $localEndpoint" }
    }

    override fun toString(): String = "KtorTcpListener($localEndpoint)"

    public companion object {
        /**
         * Binds a TCP listener to [host], an IP address or a name of this host, and [port] (0 picks a free one;
         * RFC 8323 §8.1 uses 5683 by default, the same number as UDP). `::` serves IPv4 and IPv6 peers; `0.0.0.0`,
         * the default, does on the JVM, but serves only IPv4 on the native targets.
         *
         * @param selector the ktor selector to use; when null, the listener creates one on `Dispatchers.IO`
         *   and closes it with the listener.
         * @throws CoapException with [CoapException.Reason.UNRESOLVED_HOST] when [host] is a name without an address.
         * @throws IOException when the socket cannot be bound, for example because the port is taken.
         */
        public suspend fun bind(
            host: String = "0.0.0.0",
            port: Int = 0,
            selector: SelectorManager? = null,
            loggerFactory: LoggerFactory = LoggerFactory.Global,
        ): KtorTcpListener {
            require(port in 0..65535) { "Port out of range: $port" }
            val log = loggerFactory.logger(LogTags.TRANSPORT)
            val address = SocketAddress(HostLookup().bindAddressOf(host), port)
            val owned = if (selector == null) openSelector() else null
            val server = try {
                bindTcpServerSocket(address, selector ?: owned!!, log)
            } catch (e: Throwable) {
                owned?.close()
                throw e
            }
            return KtorTcpListener(server, owned, loggerFactory).also { listener ->
                log.info { "Listening for TCP on ${listener.localEndpoint}" }
            }
        }
    }
}

private fun endpointOf(address: SocketAddress): Endpoint.Tcp = Endpoint.Tcp(address.ip.text, address.port)
