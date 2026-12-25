package dev.kcoap.load

import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.edhoc.oscore.PeerSecurity
import dev.kcoap.log.LoggerFactory
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Connection
import dev.kcoap.transport.Connector
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.MessageConnection
import dev.kcoap.transport.ktor.KtorTcpConnector
import dev.kcoap.transport.ktor.KtorUdpTransport
import dev.kcoap.transport.ktor.websocket.KtorWebSocketConnector
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.engine.cio.endpoint
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.network.selector.SelectorManager
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.Volatile
import kotlin.time.Duration
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch

/** How a client reaches the server; [LOSSY] is UDP through the [LossyProxy]. */
enum class Way { UDP, LOSSY, TCP, WS }

/** How a client's requests are protected; [OSCORE] with a pre-shared context, [EDHOC] with one from a new handshake. */
enum class Protection { NONE, OSCORE, EDHOC }

/**
 * What makes a client: the sockets' selector, the server, the keys and how the endpoint is configured. UDP is kcoap's own
 * transport unless there are [sockets] for more clients than it is made for.
 */
class DeviceFactory(
    private val scope: CoroutineScope,
    private val selector: SelectorManager,
    val keys: Keys,
    private val loggers: LoggerFactory,
    private val endpointConfig: CoapEndpointConfig,
    private val requestTimeout: Duration,
    private val sockets: ManySockets? = null,
    private val port: (Way) -> Int,
) {
    /**
     * One HTTP client for all, which every client would otherwise bring with its connector. CIO opens 100 connections to
     * one address by default and has the others wait, until they time out.
     */
    private val webSockets = HttpClient(CIO) {
        engine {
            maxConnectionsCount = MAX_WEB_SOCKETS
            endpoint.maxConnectionsPerRoute = MAX_WEB_SOCKETS
        }
        install(WebSockets) {
            maxFrameSize = 1L shl 20
            channels {
                incoming = bounded(8)
                outgoing = bounded(8)
            }
        }
    }

    /**
     * A client with a socket, connection and tokens of its own, after its handshake with [Protection.EDHOC]. A
     * pre-shared [context] is the caller's, since it must be used on, never derived again (RFC 8613 §7.2.1).
     */
    suspend fun connect(
        way: Way,
        protection: Protection,
        context: SecurityContext? = null,
        combined: Boolean = true,
    ): Device {
        val cable = Cable()
        val peers = if (protection == Protection.EDHOC) PeerSecurity() else null
        val security: ClientMessageSecurity? = peers ?: context?.let { OscoreClient(it, loggers) }
        val config = CoapClientConfig {
            this.security = security
            requestTimeout = this@DeviceFactory.requestTimeout
        }
        fun overConnections(connector: Connector) =
            CoapClient(listOf(PluggedConnector(connector, cable)), scope, config, endpointConfig)
        val client = when (way) {
            Way.UDP, Way.LOSSY -> {
                val transport = sockets?.bind()
                    ?: KtorUdpTransport.bind("127.0.0.1", selector = selector, loggerFactory = loggers)
                CoapClient(PluggedTransport(transport, cable), scope, config, endpointConfig)
            }
            Way.TCP -> overConnections(KtorTcpConnector(selector, loggers))
            Way.WS -> overConnections(KtorWebSocketConnector(webSockets, loggers))
        }
        val scheme = when (way) {
            Way.UDP, Way.LOSSY -> "coap"
            Way.TCP -> "coap+tcp"
            Way.WS -> "coap+ws"
        }
        val server = CoapUri.parse("$scheme://127.0.0.1:${port(way)}")
        val handshake: (suspend (Boolean) -> Unit)? = peers?.let { security ->
            { isCombined -> keys.handshake(client, server, security, isCombined, loggers) }
        }
        val device = Device(client, server, cable, scope, "${way.name} with ${protection.name}", handshake)
        try {
            device.renew(combined)
        } catch (e: Throwable) {
            device.leave()
            throw e
        }
        return device
    }

    fun close() = webSockets.close()

    private companion object {
        const val MAX_WEB_SOCKETS = 100_000
    }
}

/**
 * One client of the [server], the URI its requests are resolved against. With EDHOC it has a [handshake], which replaces
 * its OSCORE context by a new one ([renew]); the argument has message_3 go with the first request.
 */
class Device(
    val client: CoapClient,
    val server: CoapUri,
    private val cable: Cable,
    private val observations: CoroutineScope,
    /** How it talks to the server, for reports. */
    val kind: String,
    private val handshake: (suspend (Boolean) -> Unit)? = null,
) {
    private val renewalsBegun = AtomicInteger()
    private val renewalsEnded = AtomicInteger()

    /** Runs EDHOC again and goes on with the new OSCORE context; false for a client that has no EDHOC. */
    suspend fun renew(isCombined: Boolean): Boolean {
        if (handshake == null) return false
        renewalsBegun.incrementAndGet()
        try {
            handshake(isCombined)
        } finally {
            renewalsEnded.incrementAndGet()
        }
        return true
    }

    /** Returns a function that says whether the client may have got a new OSCORE context since. */
    fun watchRenewals(): () -> Boolean {
        val ended = renewalsEnded.get()
        return { renewalsBegun.get() > ended }
    }

    fun uri(vararg path: String, query: List<String> = emptyList()): CoapUri =
        CoapUri(server.scheme, server.host, server.port, path.toList(), query)

    /** Says goodbye: deregisters, releases its connection and closes. */
    suspend fun leave() = client.close()

    /** Takes no part any more, but keeps its socket open. */
    fun fallSilent() = cable.pull()

    /** Registers with an observable resource, and returns once the first state came, still registered. */
    suspend fun observeAndForget(vararg path: String) {
        val first = CompletableDeferred<Unit>()
        observations.launch {
            try {
                client.observe(uri(*path)).collect { first.complete(Unit) }
                first.complete(Unit)
            } catch (e: CoapException) {
                first.completeExceptionally(e)
            }
        }
        first.await()
    }

    /** Is gone from one moment to the next, as a device without power: the server is not told, not even of the end. */
    suspend fun vanish() {
        cable.pull()
        client.close()
    }
}

/** What connects a client to the network until somebody pulls it. */
class Cable {
    @Volatile
    var isPulled: Boolean = false
        private set

    fun pull() {
        isPulled = true
    }
}

private class PluggedTransport(
    private val transport: DatagramTransport,
    private val cable: Cable,
) : DatagramTransport by transport {
    override suspend fun send(to: Endpoint, datagram: ByteArray) {
        if (!cable.isPulled) transport.send(to, datagram)
    }
}

private class PluggedConnector(private val connector: Connector, private val cable: Cable) : Connector by connector {
    override suspend fun connect(peer: Endpoint): Connection = when (val connection = connector.connect(peer)) {
        is ByteStreamConnection -> object : ByteStreamConnection by connection {
            override suspend fun write(bytes: ByteArray) {
                if (!cable.isPulled) connection.write(bytes)
            }
        }
        is MessageConnection -> object : MessageConnection by connection {
            override suspend fun send(message: ByteArray) {
                if (!cable.isPulled) connection.send(message)
            }
        }
    }
}
