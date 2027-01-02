package dev.kcoap.coap.stack

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.common.KcoapException
import dev.kcoap.common.asException
import dev.kcoap.common.toHex
import dev.kcoap.log.LogTags
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.ConnectionListener
import dev.kcoap.transport.Connector
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.time.Duration
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * A CoAP endpoint: the messaging layers and the exchange layer that matches responses to requests by
 * peer and token. [dev.kcoap.coap.client.CoapClient] and [dev.kcoap.coap.server.CoapServer] are built on
 * it and can share one endpoint, so a device can be client and server on the same port.
 *
 * It runs CoAP over a [DatagramTransport] with the RFC 7252 messaging layer, and CoAP over reliable
 * transports (RFC 8323) on connections: opened on demand through [Connector]s for `coap+tcp`,
 * `coaps+tcp`, `coap+ws` and `coaps+ws` peers, reused per peer and released when idle, and accepted from
 * [ConnectionListener]s. Every connection has a messaging layer of its own, so tokens are scoped to it,
 * and its responses, notifications and failures stay with it (RFC 8323 §3.3, §7.4). One exchange layer
 * serves all of them through an internal link per peer, chosen by the kind of the peer's [Endpoint], so
 * Block-wise, Observe, Q-Block and message security behave the same on every transport.
 *
 * The endpoint runs its coroutines in [scope] and inherits its dispatcher. It starts receiving and
 * accepting once a [dev.kcoap.coap.server.CoapServer] is attached or the first request or ping goes out,
 * so a server's resources are in place before the first request arrives, whichever of a server and a
 * [dev.kcoap.coap.client.CoapClient] sharing the endpoint is created first. On Android or iOS pass a scope on
 * `Dispatchers.Default`, to keep the receive loop, timers and handlers off the main thread, that lives as long as the
 * application: with an Activity's `lifecycleScope` the endpoint would close whenever the screen is rotated.
 *
 * **Lifecycle.** An endpoint ends exactly once, in one terminal transition, whichever way it ends: [close],
 * cancelling [scope], or a datagram transport whose receive fails. Then open exchanges fail, observations
 * end with a failure for their collectors, connections are released (RFC 8323 §5.5), the transports are
 * closed, and every later request, ping or observation fails at once with a [CoapException] like
 * [closeCause]. [awaitClosed] waits for all of that, coroutines included.
 *
 * **Thread safety.** All state is guarded by locks that are never held across a suspension, and effects
 * such as sending and delivering run after the lock is released, so the endpoint is safe to use from any
 * number of coroutines on any dispatcher.
 *
 * ```
 * val endpoint = CoapEndpoint(KtorUdpTransport.bind(port = 5683), scope)
 * val server = CoapServer(endpoint) { resource("hello") { get { CoapResponse.content("Hello") } } }
 * val client = CoapClient(endpoint)
 * ```
 */
@OptIn(ExperimentalAtomicApi::class)
public class CoapEndpoint private constructor(
    datagramTransport: DatagramTransport?,
    connectors: List<Connector>,
    listeners: List<ConnectionListener>,
    scope: CoroutineScope,
    public val config: CoapEndpointConfig,
) {
    /** An endpoint on [transport], for `coap` peers; it has no connections. */
    public constructor(
        transport: DatagramTransport,
        scope: CoroutineScope,
        config: CoapEndpointConfig = CoapEndpointConfig.Default,
    ) : this(transport, emptyList(), emptyList(), scope, config)

    /**
     * An endpoint on any combination of transports: [transport] for `coap` peers, [connectors] to open
     * connections to peers of the RFC 8323 schemes they serve, [listeners] to accept connections.
     * [close] closes all of them. A request to a peer the endpoint has no transport for fails with
     * [CoapException.Reason.TRANSPORT_UNAVAILABLE]: a `coap` peer without [transport], or a peer of a scheme
     * no connector serves, unless that peer already has a connection open, as one a listener accepted.
     */
    public constructor(
        scope: CoroutineScope,
        config: CoapEndpointConfig = CoapEndpointConfig.Default,
        transport: DatagramTransport? = null,
        connectors: List<Connector> = emptyList(),
        listeners: List<ConnectionListener> = emptyList(),
    ) : this(transport, connectors, listeners, scope, config)

    private val log = config.loggerFactory.logger(LogTags.COAP_EXCHANGE)

    /** Guards the exchanges and the closed state; never held across a suspension. Internal for tests. */
    internal val lock = Mutex()
    private val exchanges = HashMap<ExchangeKey, ClientExchange>()

    /**
     * How many of [exchanges] each peer has, for [CoapEndpointConfig.maxExchangesPerPeer], without those in
     * [reservedPlaces]; under [lock].
     */
    private val exchangesPerPeer = HashMap<Endpoint, Int>()

    /**
     * The peers with an exchange of message security beyond the bounds: one a peer, for the request it sends while it
     * protects another one, such as EDHOC message_3 on its own. The other one and those beside it have taken their
     * places already and wait for it, so without a place of its own it might never go out. Under [lock].
     */
    private val reservedPlaces = HashSet<Endpoint>()

    /** Those of [exchanges] that go before a new one is refused ([markSpare]), the oldest first; under [lock]. */
    private val spareExchanges = LinkedHashSet<ClientExchange>()

    /** The size of [exchanges], written under [lock] and read without it by [stats]. */
    @Volatile
    private var exchangeCount = 0

    /** One permit per running request handler, [CoapEndpointConfig.maxConcurrentRequests] in all. */
    private val handlerPermits = Semaphore(config.maxConcurrentRequests)
    private val clockStart = config.timeSource.markNow()

    /** Warns when the time source and the dispatcher's clock disagree; shared with the links. */
    internal val clockCheck = ClockCheck(log)

    /** This endpoint's own token generator unless the configuration names one (RFC 9175 §4.2 state is per endpoint). */
    private val tokens: TokenGenerator = config.tokenGenerator ?: TokenGenerator.sessionSequence()
    private val job = SupervisorJob(scope.coroutineContext[Job])

    /**
     * Where the endpoint runs its own coroutines and those of request handlers. Every coroutine it launches
     * handles its own failures; as a last resort, when the application's scope has no
     * [CoroutineExceptionHandler], one that logs keeps an escaped exception from reaching the platform's
     * handler, which ends the process on Android and Kotlin/Native. One the application installed is kept.
     */
    internal val scope: CoroutineScope = CoroutineScope(
        scope.coroutineContext + job + CoroutineName("coap-endpoint") +
            (scope.coroutineContext[CoroutineExceptionHandler] ?: CoroutineExceptionHandler { _, e ->
                log.error(e) { "A coroutine of the endpoint failed" }
            }),
    )

    /** RFC 7252 messaging with every datagram peer, when the endpoint has a datagram transport. */
    private val datagram: DatagramLink? = datagramTransport?.let { DatagramLink(it, this, config) }

    /** The datagram transport, if the endpoint has one; for tests, which read its address. */
    internal val transport: DatagramTransport? get() = datagram?.transport

    /** RFC 8323 connections: a [ConnectionLink] per peer, opened through [connectors] or accepted from [listeners]. */
    private val connections = ReliableConnections(this, connectors, listeners, this.scope, config)

    /** The server of this endpoint, which has one at most ([serveWith], [stopServing]). */
    private val requestHandler = AtomicReference<RequestHandler?>(null)

    /** Hands requests to [handler] from now on. False if they go to another one already. */
    internal fun serveWith(handler: RequestHandler): Boolean = requestHandler.compareAndSet(null, handler)

    /** Requests are rejected from now on, unless they go to another one than [handler]. */
    internal fun stopServing(handler: RequestHandler) {
        requestHandler.compareAndSet(handler, null)
    }

    /**
     * Whether the peers support Q-Block (RFC 9177 §4.1), as the clients of this endpoint found out; shared by
     * them, and forgotten for a peer when its DTLS session ends or its connection closes.
     */
    internal val qBlockCapabilities = QBlockCapabilities()

    /** What tells the requests of this endpoint's clients for one thing apart at the server (RFC 9175 §3.5.2). */
    internal val requestTags = RequestTags()

    /** What the clients learned about [peer] goes with its session or connection. */
    private suspend fun forgetPeer(peer: Endpoint) {
        if (qBlockCapabilities.invalidate(peer)) log.debug { "Forgot whether $peer supports Q-Block" }
    }

    /**
     * Why the endpoint closed, or null while it is open: [CoapException.Reason.CLOSED] after [close] or when
     * its scope was cancelled; [CoapException.Reason.TRANSPORT_FAILED], with the transport's exception as
     * cause, when the datagram transport failed. Set once, in the terminal transition.
     */
    @Volatile
    public var closeCause: CoapException? = null
        private set

    /** True once the endpoint is closed, however that happened; see [closeCause]. */
    public val isClosed: Boolean get() = closeCause != null

    /** Completes once the terminal transition is done. */
    private val closed = CompletableDeferred<CoapException>()

    /** Completes when a server attaches or the first request goes out; only then does the endpoint receive. */
    private val attached = CompletableDeferred<Unit>()

    private val networkChange = MutableStateFlow(0)

    /**
     * Counts each [networkChanged], and the end of the endpoint: what somebody waits for may have become pointless. A count
     * and no event, so that who was busy at that moment finds out afterwards.
     */
    internal val networkChanges: StateFlow<Int> = networkChange.asStateFlow()

    init {
        log.info { "Endpoint started on ${describeTransports(connectors, listeners)}" }
        // Keep this last: it starts undispatched and reads every field above. Undispatched, the try below
        // is entered before the constructor returns, so even a scope that is already cancelled ends in the
        // terminal transition, never in an endpoint that looks open with its transport still open.
        this.scope.launch(start = CoroutineStart.UNDISPATCHED) {
            var failure: CoapException? = null
            try {
                attached.await()
                connections.start()
                failure = datagram?.run() ?: awaitCancellation()
            } finally {
                shutdown(failure ?: CoapException("Endpoint closed: its scope was cancelled", CoapException.Reason.CLOSED))
            }
        }
    }

    /**
     * Starts receiving and accepting, once: called when a server attaches, and before the first request or
     * ping. Until then datagrams and connections wait in the transports.
     */
    internal fun attach() {
        attached.complete(Unit)
    }

    /**
     * Tells the endpoint that the device may reach its peers in another way than before, or not any more: call it when the
     * device joined another network, and when the application is back after it was suspended. What would otherwise wait for
     * a long time finds out at once:
     *
     * - Observations over UDP register again, since a server knows an observer by its address (RFC 7641 §4.1). One that
     *   Q-Block carries ([dev.kcoap.coap.client.QBlockClientConfig]) does not.
     * - Each connection that this endpoint opened gets a Ping, and is dropped when nothing comes back within
     *   [ReliableTransportConfig.pingTimeout] (RFC 8323 §3.4, §5.4). Its requests and observations fail with
     *   [CoapException.Reason.CONNECTION_CLOSED] then, and the next request opens a new one.
     * - [dev.kcoap.coap.client.observeWithRetry] tries again without waiting any longer.
     *
     * Requests over UDP that are under way go on, and those that the server acknowledged before the change may wait for an
     * answer that went to the old address, until they time out. A call costs a message or two for each observation and
     * connection, so make one for each change and not in a loop. It returns at once, from any thread; on a closed endpoint
     * it does nothing.
     */
    public fun networkChanged() {
        if (isClosed) return
        log.debug { "The network changed" }
        networkChange.update { it + 1 }
        launchGuarded("check the connections") { connections.probe() }
    }

    /** The parameters messaging runs with. */
    public val parameters: TransmissionParameters get() = config.parameters

    /** Time on [CoapEndpointConfig.timeSource] since the endpoint started; every timer uses it. */
    internal fun now(): Duration = clockStart.elapsedNow()

    // ---------------------------------------------------------------- links

    /**
     * Whether [peer] is reached on a connection (RFC 8323 §8 schemes) rather than over datagrams: the one place
     * the endpoint tells the two apart, by the kind of the [Endpoint] (no scheme registry, ADR 0004).
     */
    private fun isOnConnection(peer: Endpoint): Boolean = when (peer) {
        is Endpoint.Tcp, is Endpoint.WebSocket -> true
        is Endpoint.Udp, is Endpoint.Secure, is Endpoint.Opaque -> false
    }

    /**
     * Whether a connector or listener of this endpoint serves [scheme], an RFC 8323 scheme; for `coaps+tcp` and
     * `coaps+ws`, whether one of them runs TLS.
     */
    internal fun servesConnections(scheme: CoapScheme): Boolean = connections.serves(scheme)

    /** What the link to [peer] can do, known without opening it. */
    internal fun capabilities(peer: Endpoint): LinkCapabilities =
        if (isOnConnection(peer)) LinkCapabilities.CONNECTION else LinkCapabilities.DATAGRAM

    /**
     * The link to [peer]: the datagram link, or the connection to [peer], which this opens if needed.
     *
     * @throws CoapException with [CoapException.Reason.TRANSPORT_UNAVAILABLE] when the endpoint has no
     *   transport for [peer], or as [ReliableConnections.linkFor] throws.
     */
    internal suspend fun linkFor(peer: Endpoint): PeerLink =
        if (isOnConnection(peer)) connections.linkFor(peer) else datagramLinkTo(peer)

    /**
     * The datagram link to [peer]; for a request that came in a datagram, and for tests.
     *
     * @throws CoapException with [CoapException.Reason.TRANSPORT_UNAVAILABLE] when the endpoint has no
     *   datagram transport.
     */
    internal fun datagramLinkTo(peer: Endpoint): PeerLink {
        val link = datagram ?: throw CoapException(
            "${schemeOf(peer)} needs a DatagramTransport; this endpoint has none for $peer",
            CoapException.Reason.TRANSPORT_UNAVAILABLE,
        )
        return link.to(peer)
    }

    /** The scheme a datagram [peer] is reached by, for messages: `coaps` over DTLS, else `coap`. */
    private fun schemeOf(peer: Endpoint): String = if (peer is Endpoint.Secure) "coaps" else "coap"

    /**
     * What one message to [peer] may be: the datagram size, or the peer's Max-Message-Size on its
     * connection (RFC 8323 §5.3.1), which this opens if needed.
     */
    internal suspend fun limits(peer: Endpoint): MessageLimits = linkFor(peer).limits

    // ---------------------------------------------------------------- client side

    /**
     * Sends [request] (code, options and payload; header fields are set here) to [peer] and returns the
     * exchange that collects its responses as [mode] says. The token comes from
     * [CoapEndpointConfig.tokenGenerator] unless [token] is given, which re-registers or cancels an
     * observation (RFC 7641 §3.3.1, §3.6) and replaces the exchange that had it. The token, and on a datagram
     * link the message type and Message ID, are assigned before [security] protects the request, and kept
     * afterwards. A response with a critical option that is not [recognized][isRecognized] is rejected
     * (RFC 7252 §5.4.1). On a link without message types, [confirmable] and [pacing] do not apply.
     *
     * @param pacing [Pacing.PerMessage], or [Pacing.Body] for a Non-confirmable message of a Q-Block body
     *   whose granted [BodyLease] towards [peer] holds the slot (RFC 9177 §7.2).
     * @param echo an Echo value for the request. It goes only over the security association it came
     *   from (RFC 9175 §2.3), so without it where that was replaced; [ClientExchange.sentEcho] says what went out.
     * @param isForSecurity whether [request] serves message security while another request waits for it
     *   ([reservedPlaces]): it sends one while it protects another, or an outer block of a response is missing.
     * @throws CoapException with [CoapException.Reason.TRANSPORT_UNAVAILABLE] when the endpoint has no
     *   transport for [peer], with [CoapException.Reason.CONNECTION_CLOSED] when its connection cannot be
     *   opened, with [CoapException.Reason.SECURITY] when [security] fails to protect the request, which is then
     *   not sent, or like [closeCause] once the endpoint is closed.
     * @throws IllegalArgumentException for a Confirmable request with [Pacing.Body], which would deadlock
     *   at NSTART 1 (RFC 9177 §7.1), or a lease towards another peer.
     * @throws IllegalStateException for a lease not yet granted or already released.
     */
    internal suspend fun openExchange(
        peer: Endpoint,
        request: CoapMessage,
        confirmable: Boolean,
        security: ClientMessageSecurity?,
        mode: ResponseMode = ResponseMode.Single,
        token: ByteArray? = null,
        pacing: Pacing = Pacing.PerMessage,
        isRecognized: (Int) -> Boolean = ClientExchange.BLOCKWISE_OPTIONS::contains,
        isForSecurity: Boolean = false,
        echo: BoundEcho? = null,
    ): ClientExchange {
        attach()
        // On a connection the exchange is counted before it is registered, so its idle Release (RFC 8323 §5.5)
        // cannot start in between.
        val link = if (isOnConnection(peer)) connections.reservedLinkFor(peer) else datagramLinkTo(peer)
        val exchange = try {
            link.checkPacing(confirmable, pacing)
            var registered: ClientExchange? = null
            while (registered == null) {
                var refusal: EndpointEvent.LimitReached.Limit? = null
                var spare: ClientExchange? = null
                lock.withLock {
                    // Checked under the lock that the terminal transition takes, so no exchange is added after they
                    // were all failed: it fails at once instead of waiting for a response that never comes.
                    ensureOpen()
                    val takesReserved = isForSecurity && peer !in reservedPlaces
                    refusal = if (takesReserved) null else exchangeBound(peer, token)
                    when (val limit = refusal) {
                        null -> {
                            val awaitsProtection = security != null
                            registered = register(link, token, mode, isRecognized, awaitsProtection, takesReserved)
                        }
                        else -> spare = takeSpare(peer, limit)
                    }
                }
                refusal?.let { (spare ?: throw tooManyExchanges(peer, it)).cancel() }
            }
            registered
        } catch (e: Throwable) {
            withContext(NonCancellable) { link.exchangeClosed(null) }
            throw e
        }
        try {
            val addressed = link.address(request, exchange.token, confirmable)
            var plain = addressed
            // The application's own value goes before one that nobody asked for.
            if (echo != null && echo.link == link && !(echo.isOptional && request.options.echo != null)) {
                // This saves protecting the request twice where the answer is known.
                val now = scopeNow(security, addressed, peer)
                if (now == null || now === echo.scope) plain = addressed.withEcho(echo.value)
            }
            var protected = security?.let { protect(it, plain, peer, link.limits.maxProtectedSize) }
            if (echo != null && plain !== addressed && !echo.belongsTo(link, protected.scope)) {
                // Another context than the one that was named, if any was: what it protected is not sent.
                protected?.let { exchangeEnded(it, peer) }
                plain = addressed
                protected = security?.let { protect(it, plain, peer, link.limits.maxProtectedSize) }
            }
            exchange.sentEcho = plain.options.echo
            exchange.install(protected)
            // The exchange may have ended while the request was being protected, when there was nothing to tell yet.
            if (!exchange.isOpen) protected?.let { exchangeEnded(it, peer) }
            val wire = protected?.message?.toBuilder()?.apply {
                type = plain.type
                messageId = plain.messageId
                this.token = plain.token
            }?.build() ?: plain
            exchange.request = wire
            link.sendRequest(wire, pacing, exchange) { exchange.delivery = it }
            log.with("peer" to peer, "token" to exchange.key.token).debug {
                // The path of a protected request is encrypted on the wire (RFC 8613 §4.1).
                (if (protected == null) "Request ${plain.code} ${plain.options.path}" else "Protected request ${plain.code}") +
                    if (link.capabilities.hasMessageTypes) " as ${plain.type}" else ""
            }
        } catch (e: Throwable) {
            withContext(NonCancellable) { exchange.cancel() }
            throw e
        }
        return exchange
    }

    /**
     * What names the context that [security] would protect [request] with now ([ClientMessageSecurity.cacheScope]).
     * Null, for no name, also when it fails to say: it is asked again to protect the request, and says then what is
     * wrong.
     */
    internal suspend fun scopeNow(security: ClientMessageSecurity?, request: CoapMessage, peer: Endpoint): CacheScope? {
        if (security == null) return CacheScope.Unprotected
        return try {
            security.cacheScope(request, peer)
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            log.debug { "Message security did not name its context for $peer: ${e.message}" }
            null
        }
    }

    /**
     * [security]'s protection of [request] for [peer]. Its failures are translated at this boundary, as for every
     * client call (CoapException): any exception becomes [CoapException.Reason.SECURITY], with the security
     * layer's own as cause, whatever its type, so a failing sequence-number store under OSCORE is reported like a
     * missing context. That includes a cancellation of the layer's own, such as a store's `withTimeout` expiring,
     * while the caller is still active; the caller's cancellation passes unchanged.
     */
    private suspend fun protect(
        security: ClientMessageSecurity,
        request: CoapMessage,
        peer: Endpoint,
        maxMessageSize: Int,
    ): ProtectedRequest? = translatingFailures(request, peer) { security.protectRequest(request, peer, maxMessageSize) }

    /** [ClientMessageSecurity.prepareBody] for the body of [request], with failures like those of [openExchange]. */
    internal suspend fun prepareBody(
        security: ClientMessageSecurity,
        request: CoapMessage,
        peer: Endpoint,
        mayWait: Boolean,
    ): Boolean = translatingFailures(request, peer) { security.prepareBody(request, peer, mayWait) }

    private suspend inline fun <T> translatingFailures(request: CoapMessage, peer: Endpoint, block: () -> T): T {
        try {
            return block()
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            log.debug { "Message security did not protect ${request.code} to $peer: ${e.message}" }
            throw CoapException(
                "Message security could not protect ${request.code} to $peer: ${e.message}",
                CoapException.Reason.SECURITY,
                e,
            )
        }
    }

    /**
     * Called under [lock]: the bound a new exchange with [peer] would exceed, or null. One that takes over
     * [token] from a registered exchange replaces it and needs no room.
     */
    private fun exchangeBound(peer: Endpoint, token: ByteArray?): EndpointEvent.LimitReached.Limit? = when {
        token != null && ExchangeKey(peer, token.toHex()) in exchanges -> null
        (exchangesPerPeer[peer] ?: 0) >= config.maxExchangesPerPeer -> EndpointEvent.LimitReached.Limit.EXCHANGES_PER_PEER
        exchanges.size - reservedPlaces.size >= config.maxExchanges -> EndpointEvent.LimitReached.Limit.EXCHANGES
        else -> null
    }

    /**
     * Called under [lock], after [exchangeBound]: a new exchange on [link] with [token] or a fresh one, replacing
     * an exchange that had it.
     */
    private fun register(
        link: PeerLink,
        token: ByteArray?,
        mode: ResponseMode,
        isRecognized: (Int) -> Boolean,
        awaitsProtection: Boolean,
        takesReserved: Boolean,
    ): ClientExchange {
        val peer = link.peer
        val chosen = token ?: allocateToken(peer)
        val logger = log.with("peer" to peer, "token" to chosen.toHex())
        val exchange = ClientExchange(this, link, chosen, mode, isRecognized, awaitsProtection, logger)
        val previous = exchanges.put(exchange.key, exchange)
        if (previous == null) {
            exchange.hasReservedPlace = takesReserved
            if (takesReserved) reservedPlaces += peer else exchangesPerPeer[peer] = (exchangesPerPeer[peer] ?: 0) + 1
        } else if (previous !== exchange) {
            exchange.hasReservedPlace = previous.hasReservedPlace
            previous.markReplaced()
        }
        exchangeCount = exchanges.size
        return exchange
    }

    /**
     * [exchange] waits for a response that most likely comes on another one, so it is given up when a new exchange
     * finds no room ([CoapEndpointConfig.maxExchangesPerPeer], [CoapEndpointConfig.maxExchanges]).
     */
    internal suspend fun markSpare(exchange: ClientExchange): Unit = lock.withLock {
        if (exchanges[exchange.key] === exchange) spareExchanges += exchange
    }

    /** Called under [lock]: the oldest spare exchange that makes room below [limit] for one with [peer], or null. */
    private fun takeSpare(peer: Endpoint, limit: EndpointEvent.LimitReached.Limit): ClientExchange? =
        spareExchanges.firstOrNull { limit == EndpointEvent.LimitReached.Limit.EXCHANGES || it.peer == peer }
            ?.also { spareExchanges -= it }

    /** Called under [lock]: [exchange] leaves the registry. */
    private fun unregister(exchange: ClientExchange) {
        exchanges.remove(exchange.key)
        spareExchanges -= exchange
        exchangeCount = exchanges.size
        if (exchange.hasReservedPlace) {
            reservedPlaces -= exchange.peer
            return
        }
        val remaining = (exchangesPerPeer[exchange.peer] ?: 1) - 1
        if (remaining > 0) exchangesPerPeer[exchange.peer] = remaining else exchangesPerPeer.remove(exchange.peer)
    }

    /** RFC 7252 §11.3: the request is refused rather than queued without bound. */
    private fun tooManyExchanges(peer: Endpoint, limit: EndpointEvent.LimitReached.Limit): CoapException {
        emit(EndpointEvent.LimitReached(peer, limit))
        val count = if (limit == EndpointEvent.LimitReached.Limit.EXCHANGES) {
            "The endpoint has ${config.maxExchanges} exchanges in progress (maxExchanges)"
        } else {
            "$peer has ${config.maxExchangesPerPeer} exchanges in progress (maxExchangesPerPeer)"
        }
        return CoapException(count, CoapException.Reason.IDENTIFIERS_EXHAUSTED)
    }

    private fun allocateToken(peer: Endpoint): ByteArray {
        repeat(TOKEN_ATTEMPTS) {
            val token = tokens.next(peer)
            require(token.size <= CoapMessage.MAX_TOKEN_LENGTH) { "Token generator returned ${token.size} bytes" }
            if (ExchangeKey(peer, token.toHex()) !in exchanges) return token
        }
        throw CoapException("No free token towards $peer", CoapException.Reason.IDENTIFIERS_EXHAUSTED)
    }

    /**
     * Sends a CoAP ping. To a datagram peer (RFC 7252 §4.3) an Empty Confirmable message, which a live
     * peer answers with a Reset: true if it answered, false if it never did within MAX_TRANSMIT_WAIT. To a
     * reliable peer (RFC 8323 §5.4) a Ping on its connection, opened if needed: true if the Pong came
     * within [ReliableTransportConfig.pingTimeout], false if not or if the connection failed.
     *
     * To a reliable peer, [custody] asks it to answer only once it has processed every request it received before the
     * Ping (RFC 8323 §5.4.1); datagram pings ignore it.
     *
     * @throws CoapException with [CoapException.Reason.TRANSPORT_UNAVAILABLE] when the endpoint has no
     *   transport for [peer], or like [closeCause] once the endpoint is closed, also when it closes while the
     *   ping waits for its connection or its answer, whatever the transport.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun ping(peer: Endpoint, custody: Boolean = false): Boolean {
        attach()
        lock.withLock { ensureOpen() }
        val link = try {
            linkFor(peer)
        } catch (e: CoapException) {
            if (e.reason == CoapException.Reason.TRANSPORT_UNAVAILABLE) throw e
            // The terminal transition sets closeCause before it ends the connections and their attempts, so a
            // connection the closing endpoint ended is reported as the endpoint closed, as over datagrams.
            closeCause?.let { throw closedError(it) }
            // A connection that cannot be opened is a peer that does not answer.
            log.debug { "Ping of $peer failed: ${e.message}" }
            return false
        }
        val answered = link.ping(custody)
        // A connection fails its pending Pings when it closes; closed by this endpoint, that is no answer from the peer.
        if (!answered) closeCause?.let { throw closedError(it) }
        return answered
    }

    /**
     * Waits for the exchange's next response, at most [timeout]; cancels the exchange on timeout or cancellation.
     * A timeout is [ClientExchange.responseTimeout], whose cause is the last response that failed verification.
     */
    internal suspend fun awaitResponse(exchange: ClientExchange, timeout: Duration): CoapMessage {
        try {
            return withTimeoutOrNull(timeout) { exchange.awaitResponse() }
                ?: throw exchange.responseTimeout(timeout)
        } catch (e: Throwable) {
            withContext(NonCancellable) { exchange.cancel() }
            throw e
        }
    }

    /**
     * Waits until the request of [exchange], which wants no response ([ResponseMode.Unwanted]), was acknowledged, or
     * went out where nothing acknowledges it, and returns the response if one came before that.
     */
    internal suspend fun awaitArrival(exchange: ClientExchange, timeout: Duration): CoapMessage? {
        try {
            val end = withTimeoutOrNull(timeout) { exchange.receiveCatching() }
                ?: throw exchange.responseTimeout(timeout)
            end.exceptionOrNull()?.let { throw it }
            return end.getOrNull()
        } catch (e: Throwable) {
            withContext(NonCancellable) { exchange.cancel() }
            throw e
        }
    }

    /**
     * The exchange ends: its token is free again, and its link no longer counts it. Cleanup, so it runs to the
     * end in a cancelled coroutine too.
     */
    internal suspend fun forget(exchange: ClientExchange): Unit = withContext(NonCancellable) {
        var first = false
        val registered = lock.withLock {
            first = !exchange.isForgotten
            exchange.isForgotten = true
            (exchanges[exchange.key] === exchange).also { if (it) unregister(exchange) }
        }
        if (!first) return@withContext
        exchange.link.exchangeClosed(exchange.key.token.takeIf { registered })
        exchange.protectedRequest?.let { exchangeEnded(it, exchange.peer) }
    }

    /** Tells the security layer that [request] gets no further response ([ProtectedRequest.onExchangeEnded]). */
    private suspend fun exchangeEnded(request: ProtectedRequest, peer: Endpoint): Unit = withContext(NonCancellable) {
        try {
            request.onExchangeEnded()
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            log.error(e) { "The security layer failed as an exchange with $peer ended" }
        }
    }

    /**
     * Takes the NSTART slot (RFC 7252 §4.7) of a whole Non-confirmable Q-Block body of [bodyBytes] bytes
     * towards [peer] (RFC 9177 §7.2), waiting while the peer's slots are taken, as a request would. The
     * body's messages then go out with [Pacing.Body] and take no slot of their own. The lease holds the slot
     * until [releaseBody], or for min([bodyBytes] ÷ PROBING_RATE, NON_PROBING_WAIT) at most, with the body's
     * NON_TIMEOUT_RANDOM [nonTimeoutRandom], drawn from [CoapEndpointConfig.random] when null and kept in
     * [BodyLease.nonTimeoutRandom]. A body that ends because the peer never answered may leave the lease to
     * expire instead of releasing it, so the next body to that peer waits as PROBING_RATE asks.
     *
     * The datagram link owns the leases. Towards a peer on a connection the lease is granted at once and paces
     * nothing (RFC 8323 has no NSTART), without opening the connection. A caller cancelled while waiting leaves
     * the queue.
     *
     * @throws CoapException like [closeCause] once the endpoint is closed, with
     *   [CoapException.Reason.SESSION_ENDED] when the peer's DTLS session ends while it waits, or with
     *   [CoapException.Reason.IDENTIFIERS_EXHAUSTED] beyond [CoapEndpointConfig.maxExchangesPerPeer].
     */
    internal suspend fun leaseBody(peer: Endpoint, bodyBytes: Int, nonTimeoutRandom: Duration? = null): BodyLease {
        require(bodyBytes >= 0) { "A body cannot have a negative size: $bodyBytes" }
        attach()
        if (isOnConnection(peer)) {
            // Without opening the connection, which the body's first message does.
            lock.withLock { ensureOpen() }
            return ConnectionLink.lease(peer, nonTimeoutRandom)
        }
        return datagramLinkTo(peer).leaseBody(bodyBytes, nonTimeoutRandom)
    }

    /**
     * The body of [lease] ended: its slot is free at once (RFC 7252 §4.7), and later messages may no longer
     * use the lease. Idempotent; cleanup, so it runs to the end in a cancelled coroutine too.
     */
    internal suspend fun releaseBody(lease: BodyLease): Unit = withContext(NonCancellable) {
        if (lease.isPaced) datagram?.release(lease) else ConnectionLink.release(lease)
    }

    /**
     * How much the endpoint holds now: exchanges, running handlers, what the datagram messaging layer keeps and
     * open connections ([EndpointStats]). Reading takes no lock, since every layer keeps its counts up to date as it
     * changes them, so a metrics library may poll it as often as it likes, from any thread.
     */
    public fun stats(): EndpointStats {
        val datagram = datagram
        return EndpointStats(
            exchanges = exchangeCount,
            runningHandlers = config.maxConcurrentRequests - handlerPermits.availablePermits,
            transmissions = datagram?.transmissionCount ?: 0,
            deduplicationEntries = datagram?.deduplicationEntryCount ?: 0,
            reservedMessageIds = datagram?.reservedMessageIdCount ?: 0,
            connections = connections.connectionCount,
        )
    }

    /** Body leases that hold a slot or wait for one, for tests. */
    internal suspend fun leaseCount(): Int = datagram?.leaseCount() ?: 0

    /** Exchanges in the registry, for tests. */
    internal suspend fun exchangeCount(): Int = lock.withLock { exchanges.size }

    /** The links that [DatagramLink] keeps for requests in progress, for tests. */
    internal suspend fun datagramLinkCount(): Int = datagram?.linkCount() ?: 0

    /** What the datagram messaging layer keeps, for tests; null without a datagram transport. */
    internal suspend fun messagingSizes(): UdpMessaging.Sizes? = datagram?.sizes()

    /** Whether the lock of the connections is held, for tests: events are reported outside it. */
    internal val isConnectionsLocked: Boolean get() = connections.isLocked

    private fun ClientExchange.markReplaced() {
        // The new exchange took over the token; the old one gets no more responses.
        launchGuarded("cancel a replaced exchange") { cancel() }
    }

    /**
     * Launches [block] in the endpoint's scope as a failure boundary: an exception is logged and handed to
     * [onFailure], and never escapes to the scope's exception handler. A cancellation that is not this coroutine's
     * own is such an exception, and an error of JavaScript becomes one ([failureOf]).
     */
    internal fun launchGuarded(
        name: String,
        onFailure: suspend (Exception) -> Unit = {},
        block: suspend CoroutineScope.() -> Unit,
    ): Job = scope.launch(CoroutineName(name)) {
        try {
            block()
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            log.error(e) { "Failed to $name" }
            try {
                withContext(NonCancellable) { onFailure(e) }
            } catch (thrown: Throwable) {
                val e = failureOf(thrown)
                log.error(e) { "Cleaning up after a failure to $name failed" }
            }
        }
    }

    // ---------------------------------------------------------------- lifecycle

    /**
     * Closes the endpoint: the terminal transition, with [CoapException.Reason.CLOSED]. Open exchanges fail
     * with it, observations end, connections are released (RFC 8323 §5.5), the endpoint's coroutines are
     * cancelled and the transports closed. Returns once that is done; it does not wait for the cancelled
     * coroutines, so a request handler may call it. Idempotent: after any terminal transition it only
     * waits for that one to finish.
     */
    public suspend fun close() {
        shutdown(CoapException("Endpoint closed", CoapException.Reason.CLOSED))
        closed.await()
    }

    /**
     * Waits until the endpoint is closed, by any path, and every coroutine it ran has finished, request
     * handlers included; returns [closeCause]. For graceful shutdown and tests. Called from one of the
     * endpoint's own coroutines, such as a request handler, it never returns.
     */
    public suspend fun awaitClosed(): CoapException {
        val cause = closed.await()
        job.join()
        return cause
    }

    /**
     * The terminal transition; only the first call does anything. Under the lock the state becomes closed,
     * so no exchange is registered after it; then the datagram link fails its transmissions, which it checks
     * the closed state for before it sends anything new, exchanges fail, the server drops its observers,
     * connections are released, the transport is closed and the coroutines are cancelled. Runs to the end
     * even in a cancelled coroutine.
     */
    private suspend fun shutdown(cause: CoapException): Unit = withContext(NonCancellable) {
        val open = lock.withLock {
            if (closeCause != null) return@withContext
            closeCause = cause
            exchangesPerPeer.clear()
            reservedPlaces.clear()
            exchangeCount = 0
            exchanges.values.toList().also { exchanges.clear() }
        }
        // The datagram link takes its lock here after closeCause is set, so once it failed what it had, nothing
        // new goes out.
        datagram?.close(cause)
        open.forEach { it.fail(cause) }
        // Each step runs even when one before it failed, so the endpoint always ends.
        closingStep("stop the server") { requestHandler.load()?.onEndpointClosed() }
        closingStep("close the connections") { connections.close() }
        datagram?.closeTransport()
        // Not joined: this may run on one of the endpoint's own coroutines, such as a handler.
        job.cancel()
        closed.complete(cause)
        networkChange.update { it + 1 }
        log.info { "Endpoint closed: ${cause.message}" }
    }

    private suspend fun closingStep(name: String, step: suspend () -> Unit) {
        try {
            step()
        } catch (thrown: Throwable) {
            // Under [shutdown]'s NonCancellable a CancellationException is the step's own, and ends only the step.
            log.error(thrown.asException()) { "Failed to $name while closing" }
        }
    }

    /**
     * Throws an exception like [closeCause] once the endpoint is closed: called under [lock], or under a link's
     * lock before it sends anything new, which [shutdown] takes after it set [closeCause].
     */
    internal fun ensureOpen() {
        closeCause?.let { throw closedError(it) }
    }

    /** What a call fails with once the endpoint is closed: like [closeCause], or CLOSED while it is open. */
    internal fun closedError(): CoapException =
        closedError(closeCause ?: CoapException("Endpoint closed", CoapException.Reason.CLOSED))

    /** A new exception like [cause], for one more caller that fails with it. */
    internal fun closedError(cause: CoapException): CoapException =
        CoapException(cause.message ?: "Endpoint closed", cause.reason, cause.cause)

    // ---------------------------------------------------------------- what the links deliver

    /**
     * A request on [link], new (not a duplicate); [sequence] is its number on a connection. A side without a
     * server rejects it (RFC 7252 §4.2), or on a link without Resets answers it with 5.01 Not Implemented,
     * since RFC 8323 §3.3 has every request on a connection answered with an error at least.
     */
    internal suspend fun onRequest(link: PeerLink, message: CoapMessage, sequence: Long = -1) {
        val request = InboundRequest(link, message, sequence)
        var isRunning = false
        try {
            val handler = requestHandler.load()
            if (handler == null) refuseWithoutServer(request) else isRunning = launchHandler(handler, request)
        } finally {
            if (!isRunning) link.requestDone()
        }
    }

    private suspend fun refuseWithoutServer(request: InboundRequest) {
        if (request.link.capabilities.hasReset) return request.reject(EndpointEvent.MessageRejected.Reason.NO_SERVER)
        try {
            request.refuse(CoapMessage.response(request.message, CoapCode.NOT_IMPLEMENTED))
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            // Only a peer whose CSM allows no message at all does not take this one (RFC 8323 §5.3.1).
            log.debug { "Could not answer a request from ${request.peer} with 5.01: ${e.message}" }
        }
    }

    /**
     * Runs [handler] on [request] in a coroutine of its own, while fewer than
     * [CoapEndpointConfig.maxConcurrentRequests] run, and fewer than
     * [CoapEndpointConfig.maxConcurrentRequestsPerConnection] for its connection; otherwise the request is refused
     * at once, so neither the receive loop nor the reader of a connection ever waits for a handler. Nor does a reader
     * wait to send the refusal ([ConnectionDriver.refuse]). Returns whether it runs, and [PeerLink.requestDone] follows.
     */
    private suspend fun launchHandler(handler: RequestHandler, request: InboundRequest): Boolean {
        if (!handlerPermits.tryAcquire()) {
            refuseOverloaded(request, EndpointEvent.LimitReached.Limit.CONCURRENT_REQUESTS)
            return false
        }
        val linkPermits = request.link.handlerPermits
        if (linkPermits?.tryAcquire() == false) {
            handlerPermits.release()
            refuseOverloaded(request, EndpointEvent.LimitReached.Limit.CONCURRENT_REQUESTS_PER_CONNECTION)
            return false
        }
        var ran = false
        val job = scope.launch(handler.context + CoroutineName("coap-request")) {
            ran = true
            try {
                handler.handle(request)
            } catch (thrown: Throwable) {
                val e = failureOf(thrown)
                log.error(e) { "Request handler failed on ${request.message} from ${request.peer}" }
            } finally {
                withContext(NonCancellable) { answerAbandoned(request) }
            }
        }
        // Also when the coroutine never ran, cancelled with its server before it started.
        job.invokeOnCompletion {
            handlerPermits.release()
            linkPermits?.release()
            request.link.requestDone()
            if (!ran) launchGuarded("answer a request whose handler never ran") { answerAbandoned(request) }
        }
        return true
    }

    /**
     * RFC 8323 §3.3: every request on a connection is answered. One whose handler ended without answering,
     * cancelled with its server or never started, gets 5.03 Service Unavailable, so the peer does not wait
     * for its own timeout and Pongs with Custody (§5.4.1) and a Release drain (§5.5) do not wait for it.
     * On a link with message types nothing is owed: the messaging layer acknowledges a Confirmable request on
     * its own.
     */
    private suspend fun answerAbandoned(request: InboundRequest) {
        if (request.link.capabilities.hasMessageTypes || request.isAnswered) return
        log.debug { "Answering an abandoned request from ${request.peer} with 5.03" }
        try {
            request.respond(CoapMessage.response(request.message, CoapCode.SERVICE_UNAVAILABLE))
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            log.debug { "Could not answer an abandoned request from ${request.peer}: ${e.message}" }
        }
    }

    /**
     * RFC 7252 §5.9.3.4: 5.03 Service Unavailable, with Max-Age saying when to try again. Piggybacked on the
     * ACK, it is at most 3 bytes larger than the request (the Max-Age option), an amplification factor below
     * 2 even for the smallest request (§11.3), and a duplicate of the request gets the same answer from the
     * deduplication cache. A Non-confirmable request is dropped.
     */
    private suspend fun refuseOverloaded(request: InboundRequest, limit: EndpointEvent.LimitReached.Limit) {
        emit(EndpointEvent.LimitReached(request.peer, limit))
        log.debug { "Refused a request from ${request.peer}: too many handlers are running ($limit)" }
        // No handler ran, so a duplicate may be processed again (RFC 7252 §4.5).
        request.isRepeatable = true
        if (!request.isConfirmable) return request.leaveUnanswered()
        try {
            request.refuse(CoapMessage.response(request.message, CoapCode.SERVICE_UNAVAILABLE) { options { maxAge(OVERLOAD_MAX_AGE) } })
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            log.debug { "Could not refuse a request from ${request.peer}: ${e.message}" }
        }
    }

    /**
     * A response on [link] that did not come piggybacked, new (not a duplicate), matched by token among the
     * exchanges with its peer, and on a connection among that connection's (RFC 8323 §3.3).
     *
     * A Confirmable response is acknowledged only once its exchange is sure to take it. An ACK tells the sender
     * that the message arrived, so it is never sent again (RFC 7252 §4.2); one that the full [ExchangeInbox] of a
     * Q-Block body has no room for is therefore left unacknowledged ([PeerLink.deferResponse]), and its
     * retransmission after ACK_TIMEOUT is delivered again. Whether it fits is decided before it is verified, with
     * an [ExchangeInbox.Reservation], so the security layer records nothing for it: OSCORE would otherwise have
     * its Partial IV in the replay window and refuse the retransmission, which carries the same one (RFC 8613
     * §7.4). With the room reserved, and for any other exchange, which takes every response, the response is
     * acknowledged before it is handed on: a caller that gets it and closes the endpoint at once would otherwise
     * close the transport ahead of the ACK and leave it unacknowledged. A Non-confirmable one that does not fit
     * counts as lost.
     */
    internal suspend fun onResponse(link: PeerLink, message: CoapMessage) {
        val exchange = lock.withLock { exchanges[ExchangeKey(link.peer, message.tokenHex)] }?.takeIf { it.link == link }
        if (exchange == null) {
            // RFC 7252 §5.3.2 and RFC 7641 §3.5: an unexpected response is rejected, which also cancels an
            // observation the client forgot (RFC 7641 §3.6); a connection has no Reset and drops it.
            link.rejectResponse(message, EndpointEvent.MessageRejected.Reason.UNKNOWN_TOKEN, "token ${message.tokenHex}")
            return
        }
        // RFC 8323 §3.1: on a connection there is nothing to answer at the messaging layer.
        if (!link.capabilities.hasMessageTypes) return exchange.onResponse(message)
        // A Confirmable response that the body's inbox has no room for is left for its retransmission before
        // anything verifies it, so the security layer records nothing for it (RFC 8613 §7.4).
        val inbox = (exchange.mode as? ResponseMode.Inbox)?.inbox?.takeIf { message.type == CoapMessageType.CON }
        val reservation = inbox?.let {
            it.tryReserve() ?: return link.deferResponse(message)
        }
        // RFC 7252 §5.4.1: whether a Confirmable response is acknowledged or rejected depends on its critical
        // options, which only the verified response shows; so it is answered after both, and an accepted one
        // before it is handed on, which then takes it: its room is reserved, or its exchange takes every response.
        // A Non-confirmable one that was not taken is deferred after. No timer answers a Confirmable one meanwhile
        // (UdpMessaging), so every way out of here answers or defers it.
        val taken = try {
            when (val inspection = exchange.inspect(message)) {
                is ClientExchange.Inspection.Accepted -> {
                    acknowledgeConfirmable(link, message)
                    exchange.accept(inspection.response, reservation)
                }
                is ClientExchange.Inspection.Rejected -> {
                    // The exchange ends, and its last event takes the room back.
                    reservation?.release()
                    link.rejectResponse(message, EndpointEvent.MessageRejected.Reason.UNRECOGNIZED_CRITICAL_OPTION, inspection.cause.message)
                    exchange.refuse(inspection.cause)
                    return
                }
                is ClientExchange.Inspection.Unverified -> {
                    acknowledgeConfirmable(link, message)
                    exchange.acceptUnverified(inspection.response, inspection.reason, reservation)
                }
                is ClientExchange.Inspection.Fragment -> {
                    acknowledgeConfirmable(link, message)
                    exchange.reassemble(inspection.first)
                    true
                }
                ClientExchange.Inspection.Dropped -> true
            }
        } catch (e: Throwable) {
            // An unexpected failure, of the message security or while the response was handed on: it is dropped,
            // as one that failed verification, but acknowledged, so the peer does not retransmit it until it gives
            // up and, for a notification, removes the observer (RFC 7641 §4.5). An answered one stays answered.
            withContext(NonCancellable) { link.acceptResponse(message) }
            throw e
        } finally {
            reservation?.release()
        }
        if (taken) return link.acceptResponse(message)
        // Only a Non-confirmable one can be left here: a Confirmable one was acknowledged above, and an ACK cannot
        // be taken back, so its exchange must have taken it.
        check(message.type != CoapMessageType.CON) { "A Confirmable response was acknowledged but not taken: $message" }
        link.deferResponse(message)
    }

    /**
     * Acknowledges [message] if it is Confirmable, before its exchange takes it ([onResponse]); answering it again
     * afterwards does nothing.
     */
    private suspend fun acknowledgeConfirmable(link: PeerLink, message: CoapMessage) {
        if (message.type == CoapMessageType.CON) link.acceptResponse(message)
    }

    /**
     * Everything bound to [link] ends with [cause]: the DTLS session to its peer ended (RFC 7252 §9.1.1), or
     * its connection closed (RFC 8323 §3.4, §7.4). Its exchanges fail, what the clients learned about the peer
     * and its token state go, and the server drops its observers and transfers.
     *
     * [endMessages] fails what the link still has to send. That runs once the exchanges are known: whoever waits for
     * one of them may send the next request as soon as it fails, and a datagram link to the same peer is equal to the
     * one that ended, so the new request would end with the old ones.
     */
    internal suspend fun onLinkEnded(link: PeerLink, cause: CoapException, endMessages: suspend () -> Unit = {}) {
        val peer = link.peer
        val bound = lock.withLock {
            tokens.forget(peer)
            exchanges.values.filter { it.link == link }
        }
        forgetPeer(peer)
        endMessages()
        bound.forEach { it.fail(cause) }
        requestHandler.load()?.onSessionEnded(peer)
    }

    private fun emit(event: EndpointEvent) {
        try {
            config.eventListener.onEvent(event)
        } catch (thrown: Throwable) {
            // The name only: an event may carry the path of a protected request.
            log.error(thrown.asException()) { "Event listener failed on ${event::class.simpleName}" }
        }
    }

    /** Emits an [EndpointEvent] from the server side or a link. */
    internal fun report(event: EndpointEvent) {
        emit(event)
    }

    /** Whether anyone listens to events, so that an event that takes work to build can be skipped when not. */
    internal val reportsEvents: Boolean get() = config.eventListener !== EndpointEventListener.None

    override fun toString(): String = "CoapEndpoint(${datagram?.transport ?: "no datagram transport"})"

    private fun describeTransports(connectors: List<Connector>, listeners: List<ConnectionListener>): String =
        listOfNotNull(
            datagram?.transport?.toString(),
            connectors.takeIf { it.isNotEmpty() }?.joinToString(prefix = "connectors for ") { connector ->
                connector.schemes.joinToString("/") { it.scheme }
            },
            listeners.takeIf { it.isNotEmpty() }?.joinToString(prefix = "listeners ") { it.toString() },
        ).joinToString(", ").ifEmpty { "no transport" }

    private companion object {
        const val TOKEN_ATTEMPTS = 16

        /** Seconds after which a client refused for overload may try again. */
        const val OVERLOAD_MAX_AGE = 2L
    }
}
