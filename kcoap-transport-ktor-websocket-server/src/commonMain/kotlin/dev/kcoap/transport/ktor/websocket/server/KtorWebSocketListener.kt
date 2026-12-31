package dev.kcoap.transport.ktor.websocket.server

import dev.kcoap.common.asException
import dev.kcoap.log.LogTags
import dev.kcoap.log.LoggerFactory
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Connection
import dev.kcoap.transport.ConnectionListener
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.IpLiteral
import dev.kcoap.transport.MessageConnection
import dev.kcoap.transport.ktor.websocket.KtorWebSocketConnection
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpMethod
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.createRouteScopedPlugin
import io.ktor.server.application.install
import io.ktor.server.application.pluginOrNull
import io.ktor.server.engine.ApplicationEngine
import io.ktor.server.engine.ApplicationEngineFactory
import io.ktor.server.engine.EmbeddedServer
import io.ktor.server.engine.embeddedServer
import io.ktor.server.plugins.origin
import io.ktor.server.request.ApplicationRequest
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.RouteSelector
import io.ktor.server.routing.RouteSelectorEvaluation
import io.ktor.server.routing.RoutingResolveContext
import io.ktor.server.routing.application
import io.ktor.server.routing.route
import io.ktor.server.routing.routing
import io.ktor.server.websocket.DefaultWebSocketServerSession
import io.ktor.server.websocket.WebSockets
import io.ktor.server.websocket.webSocket
import io.ktor.websocket.ChannelConfig
import io.ktor.websocket.CloseReason
import io.ktor.websocket.close
import kotlin.concurrent.Volatile
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException

/**
 * Accepts WebSockets for `coap+ws` and `coaps+ws` (RFC 8323 §4) on the ktor server, at
 * `/.well-known/coap` and only with the subprotocol `coap` (§4.1, §8.3). [start] runs a standalone server
 * on the ktor engine the application chooses, such as CIO (`io.ktor:ktor-server-cio`) or Netty; an
 * application that runs its own ktor server mounts the endpoint in its routing with [coapOverWebSockets],
 * with the WebSockets plugin installed and, for `coaps+ws`, behind its TLS. This module brings no engine.
 *
 * ```
 * val server = CoapServer(listOf(KtorWebSocketListener.start(CIO, port = 8080)), scope) { ... }
 *
 * // or inside an existing ktor application:
 * val listener = KtorWebSocketListener()
 * routing { coapOverWebSockets(listener) }
 * ```
 *
 * **Web pages.** Any page that a browser shows may open a WebSocket to any server the browser reaches. The same-origin
 * policy does not prevent it, and neither does a listener bound to 127.0.0.1 or a home network: the page runs on a
 * machine that is inside. The browser only names the page in the `Origin` header, so the listener checks that (RFC 6455
 * §10.2) and answers a handshake with 403 unless it has
 * - no `Origin`: a browser always sends one, so this is another client;
 * - one of the `allowedOrigins`; or
 * - the origin of this server itself, which is the request's `Host`: over `https`, or over `http` where the host is an
 *   IP address or `localhost`. A page over `http` under a name of this server's own, such as `http://gateway.local`, has
 *   to be in `allowedOrigins`: with DNS rebinding, a page of any other server can look just like it.
 *
 * So a page that the same application or the same reverse proxy serves works by itself, if the proxy passes the
 * browser's `Host` on, and a page from anywhere else, another port included, has to be listed. The first refusal is
 * logged as a warning with the origin to list, further ones at DEBUG. This decides about pages, not about who a client
 * is, since other programs send what they like: that takes message security (OSCORE, EDHOC) and access policies
 * (docs/adr/0023-web-origins.md).
 *
 * Each accepted peer is an [Endpoint.WebSocket] named after the scheme and the client's address, such as
 * `ws://192.0.2.7:52144`.
 *
 * A listener for `coaps+ws` reports a scheme that says its connections run TLS (RFC 8323 §9.2), which a CoAP
 * client on the same endpoint relies on, so it checks that each session arrived over TLS: one whose request the
 * engine received on a plain connector (`request.local.scheme` neither `https` nor `wss`) is closed with 1008,
 * policy violation (RFC 6455 §7.4.1), and never accepted. This matters where an application mounts the endpoint
 * on an engine with both a plain and a TLS connector. Behind a TLS-terminating proxy the engine sees plain HTTP,
 * so the listener there serves `coap+ws` (docs/adr/0010-server-side-tls.md).
 *
 * @property scheme [CoapScheme.COAP_WS], or [CoapScheme.COAPS_WS] when the server runs TLS.
 * @param allowedOrigins the web pages that may connect besides this server's own, each as a browser names it (RFC 6454
 *   §6.2): scheme, host and any port that is not the scheme's default, such as `https://app.example` or
 *   `http://localhost:3000`. There is no wildcard, and no way to list `null`, which any page can be made to send.
 * @throws IllegalArgumentException for another scheme, or an entry of [allowedOrigins] that is not such an origin.
 */
public class KtorWebSocketListener(
    override val scheme: CoapScheme = CoapScheme.COAP_WS,
    allowedOrigins: List<String> = emptyList(),
    loggerFactory: LoggerFactory = LoggerFactory.Global,
) : ConnectionListener {
    init {
        require(scheme == CoapScheme.COAP_WS || scheme == CoapScheme.COAPS_WS) { "Not a WebSocket scheme: $scheme" }
    }

    internal val log = loggerFactory.logger(LogTags.TRANSPORT)

    private val originCheck = OriginCheck(allowedOrigins, servesTls = scheme == CoapScheme.COAPS_WS)

    /** Whether a page was refused before. */
    private val hasRefused = MutableStateFlow(false)

    /** An accept() cancelled just as it gets a WebSocket drops it, and nobody else would ever close it. */
    private val pending = Channel<Accepted>(MAX_PENDING) { it.over.complete(Unit) }

    /** The WebSockets handed to [accept] that nobody has closed yet. */
    private val open = MutableStateFlow(0)

    /** Held for the moment in which a WebSocket is queued in [pending] and counted in [open], and while that closes. */
    private val admission = Mutex()

    /** The handshakes that [track] counts and the WebSockets whose session runs, a closed one until [end] is done with it. */
    private val running = MutableStateFlow(0)

    @Volatile
    private var server: EmbeddedServer<*, *>? = null

    /** Where a server started by [start] listens; null when the listener is mounted elsewhere. */
    @Volatile
    public var localEndpoint: Endpoint.WebSocket? = null
        private set

    override suspend fun accept(): Connection? = pending.receiveCatching().getOrNull()

    /**
     * Stops accepting and closes the WebSockets not accepted yet. A server started by [start] stops with it once the
     * accepted ones are closed, since they end with their server: at once when they are, as when a CoAP endpoint
     * closes, and otherwise in the background when the last one closes. Until then it turns new sessions away.
     *
     * A caller that is cancelled waits all the same, for about three seconds at most: nobody else stops the server, which
     * would keep its port.
     */
    override suspend fun close(): Unit = withContext(NonCancellable) {
        // One that is just being queued is in the queue by now, and later ones are turned away and not counted.
        admission.withLock { pending.close() }
        // All at once: each waits a second for a client that does not answer the Close frame.
        coroutineScope {
            while (true) {
                val waiting = pending.tryReceive().getOrNull() ?: break
                launch { waiting.close() }
            }
        }
        val stopping = server ?: return@withContext
        server = null
        if (open.value == 0) return@withContext stop(stopping)
        log.info { "The WebSocket server at $localEndpoint stops once its ${open.value} open connections are closed" }
        CoroutineScope(Dispatchers.Default + CoroutineName("coap-websocket-server-stop")).launch {
            open.first { it == 0 }
            stop(stopping)
        }
    }

    /** Stops [server], after a moment for the WebSockets just closed: ktor drops what it has not sent by then. */
    private suspend fun stop(server: EmbeddedServer<*, *>) {
        withTimeoutOrNull(STOP_TIMEOUT_MILLIS) { running.first { it == 0 } }
        server.stopSuspend(gracePeriodMillis = 0, timeoutMillis = STOP_TIMEOUT_MILLIS)
        log.info { "Stopped the WebSocket server at $localEndpoint" }
    }

    /** A WebSocket that [accept] gives away; [over] completes when the endpoint closed it. */
    private inner class Accepted(private val connection: KtorWebSocketConnection) : MessageConnection by connection {
        val over = CompletableDeferred<Unit>()

        override suspend fun close() {
            try {
                connection.close()
            } finally {
                over.complete(Unit)
            }
        }

        override fun toString(): String = connection.toString()
    }

    /** Whether the handshake [request] may go on, as far as the page that sent it is concerned (RFC 6455 §10.2). */
    internal fun admits(request: ApplicationRequest): Boolean {
        val origins = request.headers.getAll(HttpHeaders.Origin).orEmpty()
        val hosts = request.headers.getAll(HttpHeaders.Host).orEmpty()
        val refusal = originCheck.refusal(origins, hosts) ?: return true
        // The address of the connection, which no header can change.
        val line = "Refused a WebSocket from ${request.local.remoteAddress}: $refusal"
        // The first is likely to be the application's own page during development, so it shows at the default level. A
        // page can cause any number of them, so the others do not.
        if (hasRefused.compareAndSet(expect = false, update = true)) {
            log.warn { "$line. Further refusals are logged at DEBUG" }
        } else {
            log.debug { line }
        }
        return false
    }

    /**
     * Counts the handshake of [call] before it is answered. A client that has the answer has a WebSocket, and is owed a
     * Close frame from a listener that closes before [serve] has seen it.
     */
    internal fun track(call: ApplicationCall) {
        running.update { it + 1 }
        call.coroutineContext.job.invokeOnCompletion { running.update { it - 1 } }
    }

    /**
     * Hands [session] to [accept] and keeps it open, as ktor ends a session when its handler returns. A `coaps+ws`
     * listener first closes a session that did not arrive over TLS. One that finds the listener closed, or [MAX_PENDING]
     * others waiting, is closed with 1001.
     */
    internal suspend fun serve(session: DefaultWebSocketServerSession) {
        val point = session.call.request.origin
        val host = IpLiteral.canonical(point.remoteAddress) ?: point.remoteAddress
        val authority = if (':' in host) "[$host]" else host
        val prefix = if (scheme == CoapScheme.COAPS_WS) "wss" else "ws"
        val peer = Endpoint.WebSocket("$prefix://$authority:${point.remotePort}")
        val arrivedOver = session.call.request.local.scheme
        if (scheme == CoapScheme.COAPS_WS && arrivedOver.lowercase() !in TLS_REQUEST_SCHEMES) {
            log.warn { "Refused a WebSocket from $peer: this listener serves coaps+ws, but it arrived over $arrivedOver" }
            return end(session, CloseReason(CloseReason.Codes.VIOLATED_POLICY, "coaps+ws needs TLS"))
        }
        val connection = Accepted(KtorWebSocketConnection(session, peer))
        running.update { it + 1 }
        try {
            val isQueued = admission.withLock {
                val sent = pending.trySend(connection).isSuccess
                if (sent) open.update { it + 1 }
                sent
            }
            if (!isQueued) return end(session, CloseReason(CloseReason.Codes.GOING_AWAY, "not accepting"))
            connection.over.invokeOnCompletion { open.update { it - 1 } }
            log.debug { "Accepted a WebSocket from $peer" }
            select {
                session.closeReason.onAwait { }
                connection.over.onAwait { }
            }
            end(session, CloseReason(CloseReason.Codes.NORMAL, ""))
        } finally {
            connection.over.complete(Unit)
            running.update { it - 1 }
        }
    }

    /**
     * Closes [session] for [reason], unless it is closing already, and waits for the client's Close frame or the end of
     * its connection, for a second at most. Nothing else tells that this side's last frames have arrived (RFC 6455
     * §7.1.1): ktor's flush returns while they are in its own memory, and a server that stops then drops them. ktor itself
     * would wait without a limit; cancelled, it ends the session and closes the connection under it.
     */
    private suspend fun end(session: DefaultWebSocketServerSession, reason: CloseReason) {
        withTimeoutOrNull(STOP_TIMEOUT_MILLIS) {
            session.close(reason)
            session.coroutineContext.job.join()
        } ?: throw CancellationException("The client did not close the WebSocket")
    }

    /**
     * Warns about settings of the WebSockets plugin that let one client fill the heap: ktor's own defaults, which
     * kcoap cannot change where the application installs the plugin.
     */
    internal fun check(plugin: WebSockets) {
        if (plugin.maxFrameSize > MAX_SAFE_FRAME_SIZE) {
            log.warn {
                "The WebSockets plugin takes frames of up to ${plugin.maxFrameSize} bytes, so a client that sends one fills " +
                    "the heap: install it with maxFrameSize = KtorWebSocketListener.DEFAULT_MAX_FRAME_SIZE"
            }
        }
        if (plugin.channelsConfig.incoming.isUnlimited || plugin.channelsConfig.outgoing.isUnlimited) {
            log.warn {
                "The WebSockets plugin queues frames without a limit, so a client that does not read fills the heap: install " +
                    "it with channels { incoming = bounded($FRAME_QUEUE_CAPACITY); outgoing = bounded($FRAME_QUEUE_CAPACITY) }"
            }
        }
    }

    private val ChannelConfig.isUnlimited: Boolean get() = capacity == Channel.UNLIMITED

    override fun toString(): String = "KtorWebSocketListener(${localEndpoint ?: scheme.scheme})"

    public companion object {
        private const val STOP_TIMEOUT_MILLIS = 1000L

        /** WebSockets that wait for [accept], as many as the queue of a listening socket commonly holds. */
        private const val MAX_PENDING = 128

        /** As the client side has it: ktor has a queue of this length in two layers for each direction. */
        internal const val FRAME_QUEUE_CAPACITY = 8

        /** Above this a plugin's frame limit is no limit to speak of; an endpoint may well want messages of some MiB. */
        private const val MAX_SAFE_FRAME_SIZE = 64L shl 20

        /** What ktor engines report as the scheme of a request that arrived on a TLS connector. */
        private val TLS_REQUEST_SCHEMES = setOf("https", "wss")

        /** RFC 8323 §8.3: `coap+ws` defaults to port 80. */
        private const val DEFAULT_PORT = 80

        /**
         * Starts a ktor server on [engineFactory] that serves CoAP over WebSockets on [host] and [port]
         * (0 picks a free one), with WebSocket pings off (RFC 8323 §4.4) and short frame queues, so that a client
         * that does not read holds the server up instead of filling its heap. Frames above [maxFrameSize] are
         * refused by the WebSocket layer with 1009, until the endpoint takes the WebSocket over: then the limit follows
         * its Max-Message-Size, above which CoAP itself aborts ([KtorWebSocketConnection.limitMessageSize]).
         *
         * Web pages may connect only if [allowedOrigins] has their origin, whatever [host] is: a page in a browser on
         * this machine reaches 127.0.0.1 too ([KtorWebSocketListener]). A server started here serves no pages, so those
         * of its own can only come from a reverse proxy in front of it.
         *
         * The engine is the application's choice and dependency: `io.ktor.server.cio.CIO` from
         * `io.ktor:ktor-server-cio` runs on the JVM and the native targets, Netty on the JVM.
         *
         * On the native targets ktor's server engine cannot bind to one IPv6 address: it drops the address and
         * listens on every interface. An IPv6 literal other than `::` is therefore refused there, and `localhost`, which
         * often names `::1` first, is bound to 127.0.0.1. Another host name is given to ktor as it is; give the address
         * instead of a name that has an IPv6 address.
         *
         * @throws IllegalArgumentException for a port outside 0..65535, a frame size that is not positive, an entry of
         *   [allowedOrigins] that is not an origin, or an IPv6 address on the native targets.
         * @throws IOException when the server cannot listen there, for example because the port is taken or [host] is a
         *   name without an address.
         */
        @Throws(IOException::class, CancellationException::class)
        public suspend fun <TEngine : ApplicationEngine, TConfiguration : ApplicationEngine.Configuration> start(
            engineFactory: ApplicationEngineFactory<TEngine, TConfiguration>,
            host: String = "0.0.0.0",
            port: Int = DEFAULT_PORT,
            maxFrameSize: Long = DEFAULT_MAX_FRAME_SIZE,
            allowedOrigins: List<String> = emptyList(),
            loggerFactory: LoggerFactory = LoggerFactory.Global,
        ): KtorWebSocketListener {
            require(port in 0..65535) { "Port out of range: $port" }
            require(maxFrameSize > 0) { "Frame size must be positive: $maxFrameSize" }
            val listener = KtorWebSocketListener(CoapScheme.COAP_WS, allowedOrigins, loggerFactory)
            val server = embeddedServer(engineFactory, port = port, host = bindableHost(host, engineBindsIpv6Addresses)) {
                install(WebSockets) {
                    // RFC 8323 §4.4: WebSocket pings SHOULD NOT be used; CoAP pings test the connection.
                    pingPeriodMillis = 0
                    this.maxFrameSize = maxFrameSize
                    channels {
                        incoming = bounded(FRAME_QUEUE_CAPACITY)
                        outgoing = bounded(FRAME_QUEUE_CAPACITY)
                    }
                }
                routing { coapOverWebSockets(listener) }
            }
            val bound = try {
                server.startSuspend(wait = false)
                server.engine.resolvedConnectors().first().port
            } catch (e: Throwable) {
                // The engine may listen already, and nobody else could stop it.
                withContext(NonCancellable) {
                    server.stopSuspend(gracePeriodMillis = 0, timeoutMillis = STOP_TIMEOUT_MILLIS)
                }
                currentCoroutineContext().ensureActive()
                val reason = e.message ?: e::class.simpleName
                throw IOException("Cannot listen for WebSockets on $host:$port: $reason", e.asException())
            }
            listener.server = server
            listener.localEndpoint = Endpoint.WebSocket.of(host, bound)
            loggerFactory.logger(LogTags.TRANSPORT).info { "Serving CoAP over WebSockets at ${listener.localEndpoint}" }
            return listener
        }

        /** 1 MiB: far above the default Max-Message-Size, so CoAP's own limit answers first with an Abort. */
        public const val DEFAULT_MAX_FRAME_SIZE: Long = 1L shl 20
    }
}

/**
 * Serves CoAP over WebSockets at `/.well-known/coap` with the subprotocol `coap` (RFC 8323 §4.1, §8.3),
 * handing every session to [listener]. Requires the ktor WebSockets plugin; give it no ping period
 * (RFC 8323 §4.4), and limits, since by default it has none and one client could fill the heap. A plugin without them is
 * logged as a warning here:
 *
 * ```
 * install(WebSockets) {
 *     maxFrameSize = KtorWebSocketListener.DEFAULT_MAX_FRAME_SIZE
 *     channels { incoming = bounded(8); outgoing = bounded(8) }
 * }
 * routing { coapOverWebSockets(listener) }
 * ```
 *
 * Once the endpoint takes a session over, its frame limit follows the endpoint's Max-Message-Size.
 *
 * A handshake that a web page of a foreign origin opened is answered with 403 before the upgrade
 * ([KtorWebSocketListener]). Whatever else the application serves is not checked.
 */
public fun Route.coapOverWebSockets(listener: KtorWebSocketListener) {
    application.pluginOrNull(WebSockets)?.let(listener::check)
    route(CoapScheme.WEBSOCKET_PATH, HttpMethod.Get) {
        // On a node of its own, so that the check covers these handshakes and nothing that the application has here.
        createChild(HandshakeSelector()).apply {
            install(
                createRouteScopedPlugin("CoapHandshake") {
                    onCall { call ->
                        if (listener.admits(call.request)) listener.track(call) else call.respond(HttpStatusCode.Forbidden)
                    }
                },
            )
            webSocket(protocol = CoapScheme.WEBSOCKET_SUBPROTOCOL) { listener.serve(this) }
        }
    }
}

/** Matches whatever its children match. Each is a node of its own, unlike that of a path, which ktor would share. */
private class HandshakeSelector : RouteSelector() {
    override suspend fun evaluate(context: RoutingResolveContext, segmentIndex: Int): RouteSelectorEvaluation =
        RouteSelectorEvaluation.Transparent

    override fun toString(): String = "(CoAP handshake)"
}
