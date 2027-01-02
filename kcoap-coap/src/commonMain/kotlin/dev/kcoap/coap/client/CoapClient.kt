package dev.kcoap.coap.client

import dev.kcoap.coap.BodySource
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.LinkFormat
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.WebLink
import dev.kcoap.coap.authority
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.stack.Blockwise
import dev.kcoap.coap.stack.BoundEcho
import dev.kcoap.coap.stack.ClientExchange
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.MessageLimits
import dev.kcoap.coap.stack.OperationKey
import dev.kcoap.coap.stack.Pacing
import dev.kcoap.coap.stack.RequestTags
import dev.kcoap.coap.stack.ResponseMode
import dev.kcoap.common.KcoapException
import dev.kcoap.log.LogTags
import dev.kcoap.log.Logger
import dev.kcoap.transport.ChannelSecurityKind
import dev.kcoap.transport.Connector
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.Volatile
import kotlin.time.Duration
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.ChannelResult
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.transformWhile
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * A CoAP client on a [CoapEndpoint].
 *
 * Every call suspends until the whole response is there: block-wise transfers are done in both
 * directions (RFC 7959, or Q-Block of RFC 9177 when [CoapClientConfig.qBlock] turns it on and the server
 * supports it), separate responses are awaited (RFC 7252 §5.2.2), a request answered by a 4.01 with Echo is
 * repeated with that Echo value, at most twice (RFC 9175 §2.3; [CoapClientConfig.echoRetry], also for a value that
 * came with a success, which the next request returns), and message
 * security protects each message ([CoapClientConfig.security]). With [CoapClientConfig.responseCache] set, a GET or
 * FETCH may be answered from the client's own cache instead (RFC 7252 §5.6).
 *
 * **Errors.** Error codes (4.xx, 5.xx) are returned as responses, not thrown. A call fails with:
 * - [CoapException] for everything that goes wrong at runtime, whatever the layer; its [CoapException.reason]
 *   says what: the peer did not answer ([CoapException.Reason.TRANSMISSION_TIMEOUT],
 *   [CoapException.Reason.RESPONSE_TIMEOUT]) or refused ([CoapException.Reason.RESET]), the DTLS session or
 *   connection ended ([CoapException.Reason.SESSION_ENDED], [CoapException.Reason.CONNECTION_CLOSED]), the
 *   response broke the protocol ([CoapException.Reason.BAD_RESPONSE], [CoapException.Reason.BLOCKWISE_FAILED]),
 *   message security could not protect the request ([CoapException.Reason.SECURITY]) or verify its only answer
 *   ([CoapException.Reason.UNVERIFIED_RESPONSE]), the host could not be resolved
 *   ([CoapException.Reason.UNRESOLVED_HOST]), a limit was reached ([CoapException.Reason.MESSAGE_TOO_LARGE],
 *   [CoapException.Reason.IDENTIFIERS_EXHAUSTED]), or the endpoint cannot serve it
 *   ([CoapException.Reason.TRANSPORT_UNAVAILABLE], [CoapException.Reason.TRANSPORT_FAILED],
 *   [CoapException.Reason.CLOSED]). Lower layers' exceptions arrive as its cause, never on their own.
 * - `IllegalArgumentException` or `IllegalStateException` only for a mistake of the caller: a URI string that
 *   is not a CoAP URI, a FETCH without Content-Format, or observing with a method other than GET or FETCH.
 * - `CancellationException` only when the calling coroutine is cancelled, which cancels the exchange. A lower
 *   layer that cancels itself while the caller is still active, as a resolver whose own `withTimeout` expires
 *   does, fails the call with [CoapException] like any other failure of that layer.
 *
 * Every request, [ping] and [discover] lists [KcoapException], the root of [CoapException], and
 * `CancellationException` in `@Throws`, so on Apple platforms Swift catches these failures as an `NSError`, with the
 * Kotlin exception in its `userInfo` under `"KotlinException"`. The overloads that take the URI as a string list
 * `IllegalArgumentException` too, as [CoapUri.parse] does. Any other mistake of the caller is not listed and ends the
 * process there, as a failed precondition does in Swift.
 *
 * Under message security the client acts only on responses it verified (ADR 0008). A protected request answered
 * only by an error that came without message security, such as OSCORE's unprotected 4.01 (RFC 8613 §8.2), is
 * not repeated for its Echo option nor continued block-wise: it throws [CoapException] with
 * [CoapException.Reason.UNVERIFIED_RESPONSE], whose [CoapException.response] is that error. A security layer
 * that cannot protect a request it should, such as kcoap-oscore's without a context for the peer, fails it
 * before anything is sent, with [CoapException.Reason.SECURITY] and the layer's `MessageSecurityException` as
 * cause.
 *
 * Once the endpoint is closed, by [close], by its scope or by a failed transport, every call throws
 * [CoapException] with [CoapEndpoint.closeCause]'s reason, at once and without resolving the host, and every
 * [observe] flow fails with it. A call racing [CoapEndpoint.close] fails the same way: whether the endpoint is
 * closed is decided under the lock that registers the exchange, so no request waits for a response after it.
 *
 * The client is safe to use from any number of coroutines; it runs on the dispatcher of the endpoint's
 * scope, so on Android or iOS give it one of the application's on `Dispatchers.Default`. Creating it
 * does not start the endpoint receiving; its first request or ping does, so on an endpoint shared with
 * a [dev.kcoap.coap.server.CoapServer] the two may be created in either order.
 *
 * Thread safe: one client serves any number of requests and observations at once, from any coroutine.
 *
 * The URI's scheme picks the transport: `coap` goes over the endpoint's datagram transport, `coap+tcp`,
 * `coaps+tcp`, `coap+ws` and `coaps+ws` (RFC 8323 §8) over connections that its connectors open on
 * demand. On connections, message sizes and block sizes follow the server's Max-Message-Size, with BERT
 * blocks when both sides support them (RFC 8323 §6). A `coaps` URI needs DTLS (RFC 7252 §6.2, §9.1), which
 * kcoap does not have yet, so every call with one fails with [CoapException.Reason.TRANSPORT_UNAVAILABLE] before
 * its host is resolved: nothing goes out in plaintext. A `coaps+tcp` or `coaps+ws` URI needs TLS (RFC 8323 §9)
 * and fails the same way unless a connector or listener of the endpoint serves its scheme, which a transport
 * does only when it runs TLS for it, as kcoap-transport-ktor's `KtorTlsConnector` (`coaps+tcp`, on the JVM) and
 * the WebSocket connector (`coaps+ws`, where its engine authenticates the server: Apple, browsers, Node.js, or
 * an `HttpClient` the application passes) do.
 *
 * ```
 * val client = CoapClient(KtorUdpTransport.bind(), scope)
 * val response = client.get("coap://192.0.2.1/sensors/temp")
 * client.put("coap://192.0.2.1/config", "on".encodeToByteArray(), ContentFormat.TEXT_PLAIN)
 * client.observe("coap://192.0.2.1/time").take(3).collect { println(it.payloadAsText()) }
 *
 * val tcp = CoapClient(listOf(KtorTcpConnector(), KtorWebSocketConnector()), scope)
 * tcp.get("coap+tcp://192.0.2.1/sensors/temp")
 * tcp.get("coap+ws://example.org/sensors/temp")
 * ```
 */
public class CoapClient private constructor(
    public val endpoint: CoapEndpoint,
    public val config: CoapClientConfig,
    private val ownsEndpoint: Boolean,
    /**
     * Which critical options of a response a proxy takes, whose requests are other people's; null for every other
     * client.
     */
    private val forwarded: ((Int) -> Boolean)? = null,
) {
    /** A client on an existing [endpoint], which a [dev.kcoap.coap.server.CoapServer] may share. */
    public constructor(endpoint: CoapEndpoint, config: CoapClientConfig = CoapClientConfig.Default) : this(endpoint, config, false)

    /** The client of a [dev.kcoap.coap.server.ForwardProxy] on [upstream], with [config]. */
    internal constructor(upstream: CoapEndpoint, config: CoapClientConfig, isRecognized: (Int) -> Boolean) :
        this(upstream, config, ownsEndpoint = false, forwarded = isRecognized)

    /** A client on a new endpoint over [transport]; [close] closes both. */
    public constructor(
        transport: DatagramTransport,
        scope: CoroutineScope,
        config: CoapClientConfig = CoapClientConfig.Default,
        endpointConfig: CoapEndpointConfig = CoapEndpointConfig.Default,
    ) : this(CoapEndpoint(transport, scope, endpointConfig), config, true)

    /**
     * A client for CoAP over reliable transports (RFC 8323) on a new endpoint: requests to `coap+tcp`,
     * `coaps+tcp`, `coap+ws` or `coaps+ws` URIs open connections through [connectors], reuse them per peer
     * and release them when idle ([dev.kcoap.coap.stack.ReliableTransportConfig.idleTimeout]). [close]
     * closes the endpoint and its connections.
     */
    public constructor(
        connectors: List<Connector>,
        scope: CoroutineScope,
        config: CoapClientConfig = CoapClientConfig.Default,
        endpointConfig: CoapEndpointConfig = CoapEndpointConfig.Default,
    ) : this(CoapEndpoint(scope, endpointConfig, connectors = connectors), config, true)

    private val log = endpoint.config.loggerFactory.logger(LogTags.COAP_CLIENT)
    internal val blockwise = BlockwiseClient(this)

    /** Q-Block (RFC 9177), when [CoapClientConfig.qBlock] turns it on; a proxy need not know those options (§4.1). */
    internal val qBlock: QBlockClient? =
        if (config.qBlock.isEnabled && config.proxy == null) QBlockClient(this) else null

    /** The Echo values for the next request to each server (RFC 9175 §2.3). */
    private val echoes = EchoMemory()

    /** The response cache, when [CoapClientConfig.responseCache] turns it on. */
    internal val caching: CachingClient? = config.responseCache?.let { CachingClient(this, it) }

    /** Guards [observations]; internal for tests. */
    internal val observationLock = Mutex()
    /** In the order they began. */
    private val observations = LinkedHashMap<ClientObservation.Key, ClientObservation>()

    /** The size of [observations], written under [observationLock] and read without it. */
    @Volatile
    internal var observationsHeld: Int = 0
        private set

    internal val requestTimeout: Duration get() = config.requestTimeout ?: endpoint.parameters.exchangeLifetime

    /**
     * A logger for what follows on [request] to [peer]. Its path is a field only when the request goes out in clear:
     * message security encrypts it on the wire (RFC 8613 §4.1). Nor is it when somebody else asks, through a proxy.
     */
    internal fun loggerFor(peer: Endpoint, request: CoapMessage): Logger =
        if (config.security == null && forwarded == null) {
            log.with("peer" to peer, "path" to request.options.path)
        } else {
            log.with("peer" to peer)
        }

    internal val securityReserve: Int get() = if (config.security != null) config.securityReserve else 0

    /**
     * The critical options the client processes in a response: Block1 and Block2 (RFC 7959); OSCORE is gone
     * after verification. The endpoint rejects a response with any other one, and with one it cannot read: a separate
     * response with a Reset, and the request fails with [CoapException.Reason.BAD_RESPONSE]. Requests sent
     * with Q-Block recognize Q-Block1 and Q-Block2 as well ([QBlockClient.RECOGNIZED_OPTIONS]); every other
     * request rejects them, since a server sends them only to a request that carried one (RFC 9177 §4.1). The client
     * of a proxy takes those too that are safe to forward, for its own client to judge (RFC 7252 §5.4.2).
     */
    internal val isRecognized: (Int) -> Boolean = forwarded ?: ClientExchange.BLOCKWISE_OPTIONS::contains

    // ---------------------------------------------------------------- methods

    /**
     * Sends [request] and returns its whole response: with Q-Block (RFC 9177) where [CoapClientConfig.qBlock]
     * allows it and the server supports it, otherwise with Block1 and Block2 (RFC 7959) where the body needs
     * them.
     *
     * With [CoapClientConfig.responseCache] set, a GET or FETCH that a kept response answers, fresh by its Max-Age, sends
     * nothing unless it [bypasses the cache][CoapRequest.bypassesCache]; its response has the Max-Age that is left. One
     * that is no longer fresh but has an ETag is validated: the caller gets it as a 2.05, never the server's 2.03. A request
     * with an ETag option of its own always goes to the server, and its 2.03 to the caller.
     *
     * A request whose own Block2 option names block 1 or a later one asks for that block alone (RFC 7959 §2.4,
     * random access): the response holds it as it came, with the Block2 option that says which part of the body it
     * is and whether more follow. In every other response the body is whole and Block2 is gone. A Block2 option of
     * block 0 proposes the block size, in place of [CoapClientConfig.preferredBlockSize].
     *
     * A request with No-Response (RFC 7967) that leaves some classes of responses open waits for one of those, and
     * fails with [CoapException.Reason.RESPONSE_TIMEOUT] when the server keeps quiet, since a lost request looks the
     * same. That goes for a body uploaded in blocks as well: with 8 in the option's value, a server that takes every
     * block but refuses the whole says nothing. One that wants no response at all goes with [send].
     *
     * @throws IllegalArgumentException for a request whose No-Response option suppresses every response.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun request(request: CoapRequest): CoapResponse {
        requireResponse(request)
        requireNoProxyOption(request)
        return outsideSendLimit { resolveAndSend(request) }
    }

    private fun requireResponse(request: CoapRequest) = require(!request.options.wantsNoResponse) {
        "No-Response ${request.options.noResponse} suppresses every response (RFC 7967 §2.1): use send()"
    }

    /** Two of them would name two targets, or repeat an option that no proxy takes twice (RFC 7252 §5.4.5). */
    private fun requireNoProxyOption(request: CoapRequest) = require(
        config.proxy == null || request.options.none { it.number in PROXY_OPTIONS },
    ) {
        "The request has a Proxy-Uri or Proxy-Scheme option, and the client a proxy: leave out one of them"
    }

    /**
     * Sends [request] and wants no response (RFC 7967), as for an update that the next one replaces anyway. It gets a
     * No-Response option of 26, which suppresses every class of them, if it has none.
     *
     * Returns when a Confirmable request was acknowledged, which says that it arrived but not what came of it, and when
     * a Non-confirmable one, or one on a connection, went out, which says nothing at all (§2.1). A body in blocks is
     * uploaded as always, and only its last block goes unanswered. The result is null, or the response of a server that
     * answered in its ACK all the same: one that does not know the option, or refuses a block that more follow.
     *
     * Non-confirmable requests to one server follow each other at PROBING_RATE (RFC 7252 §4.7), 1 byte per second
     * unless [dev.kcoap.coap.stack.TransmissionParameters.probingRate] says otherwise, since nothing tells that it gets
     * them: this waits for its turn. A resource that asks for fresh requests (RFC 9175 §2.3) needs a Confirmable one,
     * whose ACK can bring the Echo value.
     *
     * A [proxy][CoapClientConfig.proxy] over UDP may ask for that value too, before it forwards anything. Then a
     * Non-confirmable request goes out again with it, after this returned, unless [CoapClientConfig.echoRetry] is off.
     * If the question is lost the request is too, and nothing tells. And its ACK says that the request arrived there. An
     * error that the server behind it takes longer for, such as that it lost the keys, reaches nobody, so ask for a
     * response from time to time.
     *
     * @throws IllegalArgumentException for a request whose No-Response option leaves a class of responses open.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun send(request: CoapRequest): CoapResponse? {
        val isSilent = request.options.wantsNoResponse
        require(isSilent || CoapOptions.NO_RESPONSE.number !in request.options) {
            "No-Response ${request.options.noResponse} leaves some responses open (RFC 7967 §2.1): use request()"
        }
        requireNoProxyOption(request)
        val silent = if (isSilent) request else request.toBuilder().options { noResponse(NO_RESPONSE_AT_ALL) }.build()
        return outsideSendLimit {
            val peer = resolve(silent.uri)
            log.debug { "${if (config.security == null) "$silent" else "${silent.method}"} to $peer, silently" }
            val message = message(silent, peer)
            when (caching) {
                null -> sendSilently(peer, message, silent.isConfirmable)
                else -> caching.sendSilently(peer, message, silent.isConfirmable)
            }
        }
    }

    private suspend fun resolveAndSend(request: CoapRequest, body: BodySource? = null): CoapResponse {
        val peer = resolve(request.uri)
        log.debug {
            val streamed = if (body == null) "" else " with ${body.size} bytes"
            "${if (config.security == null) "$request" else "${request.method}"}$streamed to $peer"
        }
        val message = message(request, peer)
        val mayUseQBlock = !request.avoidsQBlock
        return caching?.send(peer, message, request.isConfirmable, request.bypassesCache, mayUseQBlock, body)
            ?: send(peer, message, request.isConfirmable, mayUseQBlock, body)
    }

    /**
     * Sends [request], which has no payload of its own, with a body that is read from [body] while it is sent, for one that
     * is not to be held in memory, such as a firmware file. It goes in Block1 or Q-Block1 blocks, and no more of it is held
     * than the blocks on their way, so the same source can go to many servers at the same time.
     *
     * For POST, PUT, FETCH, PATCH and iPATCH. Everything else is as with the other [request].
     *
     * @throws CoapException when the request does not complete, with [CoapException.Reason.BLOCKWISE_FAILED] also when
     *   [body] cannot be read, whose exception is the cause, or is larger than [BodySource.MAX_SIZE].
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun request(request: CoapRequest, body: BodySource): CoapResponse {
        require(request.method in METHODS_WITH_BODY) { "A ${request.method} has no body" }
        require(request.payloadSize == 0) { "The request has a payload of its own besides the body" }
        require(body.size == 0L || request.options.contentFormat != null || request.method !in METHODS_WITH_FORMAT) {
            "The body of a ${request.method} needs a Content-Format (RFC 8132 §3)"
        }
        if (body.size > BodySource.MAX_SIZE) {
            val what = "A body of ${body.size} bytes is larger than ${BodySource.MAX_SIZE}"
            throw CoapException(what, CoapException.Reason.BLOCKWISE_FAILED)
        }
        if (body.size <= Blockwise.MAX_BLOCK_SIZE) {
            val whole = body.readForRequest(0, body.size.toInt())
            return request(request.toBuilder().apply { payload = whole }.build())
        }
        requireResponse(request)
        requireNoProxyOption(request)
        return outsideSendLimit { resolveAndSend(request, body) }
    }

    /**
     * Sends [request], a GET or FETCH, and has [receive] take the response while its body still comes, for a body that is not
     * to be held in memory:
     *
     * ```
     * client.download("coap://server/firmware") { response ->
     *     check(response.isSuccess) { "No firmware: ${response.toResponse().payloadAsText()}" }
     *     response.body.collect { file.write(it) }
     * }
     * ```
     *
     * [CoapClientConfig.maxResponseBodySize] does not bound the body, since nothing of it is kept: the application decides
     * how much it takes. The download ends with [receive], also in the middle of the body. The response cache has no part
     * in it. Returns what [receive] does.
     *
     * @throws CoapException when no response comes, and from [StreamedResponse.body] when the body does not come to its end.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun <R> download(request: CoapRequest, receive: suspend (StreamedResponse) -> R): R {
        require(request.method == CoapCode.GET || request.method == CoapCode.FETCH) { "Only GET and FETCH download" }
        requireResponse(request)
        requireNoProxyOption(request)
        return outsideSendLimit {
            val peer = resolve(request.uri)
            log.debug { "${if (config.security == null) "$request" else "${request.method}"} to $peer, as a stream" }
            val received = withTag(peer, message(request, peer), isOneCall = false) { message ->
                val call = if (config.security == null) null else ProtectedCall()
                qBlock?.takeUnless { request.avoidsQBlock }
                    ?.download(peer, message, request.isConfirmable, call, receive)
                    ?: QBlockClient.Received(blockwise.download(peer, message, request.isConfirmable, call, receive))
            }
            received.value
        }
    }

    /** Downloads [uri] with GET; see the other [download]. [configure] adds options or makes the GET Non-confirmable. */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun <R> download(
        uri: CoapUri,
        configure: CoapRequest.Builder.() -> Unit = {},
        receive: suspend (StreamedResponse) -> R,
    ): R = download(CoapRequest.Builder(CoapCode.GET, uri).apply(configure).build(), receive)

    /** Downloads the CoAP URI [uri] with GET; see the other [download]. */
    @Throws(KcoapException::class, IllegalArgumentException::class, CancellationException::class)
    public suspend fun <R> download(
        uri: String,
        configure: CoapRequest.Builder.() -> Unit = {},
        receive: suspend (StreamedResponse) -> R,
    ): R = download(CoapUri.parse(uri), configure, receive)

    /** Sends a [method] request to [uri], set up by [configure]. */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun request(method: CoapCode, uri: CoapUri, configure: CoapRequest.Builder.() -> Unit = {}): CoapResponse =
        request(CoapRequest.Builder(method, uri).apply(configure).build())

    /** GET (RFC 7252 §5.8.1) of [uri]; [configure] adds options or makes it Non-confirmable. */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun get(uri: CoapUri, configure: CoapRequest.Builder.() -> Unit = {}): CoapResponse =
        request(CoapCode.GET, uri, configure)

    /** GET of the CoAP URI [uri]. */
    @Throws(KcoapException::class, IllegalArgumentException::class, CancellationException::class)
    public suspend fun get(uri: String, configure: CoapRequest.Builder.() -> Unit = {}): CoapResponse =
        get(CoapUri.parse(uri), configure)

    /** DELETE (RFC 7252 §5.8.4) of [uri]. */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun delete(uri: CoapUri, configure: CoapRequest.Builder.() -> Unit = {}): CoapResponse =
        request(CoapCode.DELETE, uri, configure)

    /** DELETE of the CoAP URI [uri]. */
    @Throws(KcoapException::class, IllegalArgumentException::class, CancellationException::class)
    public suspend fun delete(uri: String, configure: CoapRequest.Builder.() -> Unit = {}): CoapResponse =
        delete(CoapUri.parse(uri), configure)

    /** POST (RFC 7252 §5.8.2) of [payload] in [contentFormat] to [uri]; large bodies go in Block1 blocks. */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun post(
        uri: CoapUri,
        payload: ByteArray = ByteArray(0),
        contentFormat: Int? = null,
        configure: CoapRequest.Builder.() -> Unit = {},
    ): CoapResponse = withBody(CoapCode.POST, uri, payload, contentFormat, configure)

    /** POST to the CoAP URI [uri]. */
    @Throws(KcoapException::class, IllegalArgumentException::class, CancellationException::class)
    public suspend fun post(
        uri: String,
        payload: ByteArray = ByteArray(0),
        contentFormat: Int? = null,
        configure: CoapRequest.Builder.() -> Unit = {},
    ): CoapResponse = post(CoapUri.parse(uri), payload, contentFormat, configure)

    /** POST of [body], which is read while it is sent, in [contentFormat] to [uri]; see [request]. */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun post(
        uri: CoapUri,
        body: BodySource,
        contentFormat: Int? = null,
        configure: CoapRequest.Builder.() -> Unit = {},
    ): CoapResponse = withBody(CoapCode.POST, uri, body, contentFormat, configure)

    /** POST of [body], which is read while it is sent, to the CoAP URI [uri]; see [request]. */
    @Throws(KcoapException::class, IllegalArgumentException::class, CancellationException::class)
    public suspend fun post(
        uri: String,
        body: BodySource,
        contentFormat: Int? = null,
        configure: CoapRequest.Builder.() -> Unit = {},
    ): CoapResponse = post(CoapUri.parse(uri), body, contentFormat, configure)

    /** PUT (RFC 7252 §5.8.3) of [payload] in [contentFormat] to [uri]; large bodies go in Block1 blocks. */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun put(
        uri: CoapUri,
        payload: ByteArray = ByteArray(0),
        contentFormat: Int? = null,
        configure: CoapRequest.Builder.() -> Unit = {},
    ): CoapResponse = withBody(CoapCode.PUT, uri, payload, contentFormat, configure)

    /** PUT to the CoAP URI [uri]. */
    @Throws(KcoapException::class, IllegalArgumentException::class, CancellationException::class)
    public suspend fun put(
        uri: String,
        payload: ByteArray = ByteArray(0),
        contentFormat: Int? = null,
        configure: CoapRequest.Builder.() -> Unit = {},
    ): CoapResponse = put(CoapUri.parse(uri), payload, contentFormat, configure)

    /** PUT of [body], which is read while it is sent, in [contentFormat] to [uri]; see [request]. */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun put(
        uri: CoapUri,
        body: BodySource,
        contentFormat: Int? = null,
        configure: CoapRequest.Builder.() -> Unit = {},
    ): CoapResponse = withBody(CoapCode.PUT, uri, body, contentFormat, configure)

    /** PUT of [body], which is read while it is sent, to the CoAP URI [uri]; see [request]. */
    @Throws(KcoapException::class, IllegalArgumentException::class, CancellationException::class)
    public suspend fun put(
        uri: String,
        body: BodySource,
        contentFormat: Int? = null,
        configure: CoapRequest.Builder.() -> Unit = {},
    ): CoapResponse = put(CoapUri.parse(uri), body, contentFormat, configure)

    /**
     * FETCH (RFC 8132 §2) of the part of [uri] that [payload] selects, in [contentFormat], which §2.3.1 requires: a
     * server answers 4.15 Unsupported Content-Format to one it does not know.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun fetch(
        uri: CoapUri,
        payload: ByteArray,
        contentFormat: Int,
        configure: CoapRequest.Builder.() -> Unit = {},
    ): CoapResponse = withBody(CoapCode.FETCH, uri, payload, contentFormat, configure)

    /** FETCH to the CoAP URI [uri]. */
    @Throws(KcoapException::class, IllegalArgumentException::class, CancellationException::class)
    public suspend fun fetch(
        uri: String,
        payload: ByteArray,
        contentFormat: Int,
        configure: CoapRequest.Builder.() -> Unit = {},
    ): CoapResponse = fetch(CoapUri.parse(uri), payload, contentFormat, configure)

    /** PATCH (RFC 8132 §3) of [uri] with the changes in [payload], described in [contentFormat], such as JSON Patch. */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun patch(
        uri: CoapUri,
        payload: ByteArray,
        contentFormat: Int,
        configure: CoapRequest.Builder.() -> Unit = {},
    ): CoapResponse = withBody(CoapCode.PATCH, uri, payload, contentFormat, configure)

    /** PATCH to the CoAP URI [uri]. */
    @Throws(KcoapException::class, IllegalArgumentException::class, CancellationException::class)
    public suspend fun patch(
        uri: String,
        payload: ByteArray,
        contentFormat: Int,
        configure: CoapRequest.Builder.() -> Unit = {},
    ): CoapResponse = patch(CoapUri.parse(uri), payload, contentFormat, configure)

    /** iPATCH (RFC 8132 §3): an idempotent PATCH, so changes that may be applied twice. */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun ipatch(
        uri: CoapUri,
        payload: ByteArray,
        contentFormat: Int,
        configure: CoapRequest.Builder.() -> Unit = {},
    ): CoapResponse = withBody(CoapCode.IPATCH, uri, payload, contentFormat, configure)

    /** iPATCH to the CoAP URI [uri]. */
    @Throws(KcoapException::class, IllegalArgumentException::class, CancellationException::class)
    public suspend fun ipatch(
        uri: String,
        payload: ByteArray,
        contentFormat: Int,
        configure: CoapRequest.Builder.() -> Unit = {},
    ): CoapResponse = ipatch(CoapUri.parse(uri), payload, contentFormat, configure)

    private suspend fun withBody(
        method: CoapCode,
        uri: CoapUri,
        payload: ByteArray,
        contentFormat: Int?,
        configure: CoapRequest.Builder.() -> Unit,
    ): CoapResponse = request(method, uri) {
        this.payload = payload
        contentFormat?.let { contentFormat(it) }
        configure()
    }

    private suspend fun withBody(
        method: CoapCode,
        uri: CoapUri,
        body: BodySource,
        contentFormat: Int?,
        configure: CoapRequest.Builder.() -> Unit,
    ): CoapResponse {
        val request = CoapRequest.Builder(method, uri).apply {
            contentFormat?.let { contentFormat(it) }
            configure()
        }
        return request(request.build(), body)
    }

    /**
     * Observes [request]'s target (RFC 7641): the flow registers when collected, emits the first response
     * and every fresher notification, and completes after a response that ends the observation (one
     * without Observe, or an error code, which is emitted last). It fails with [CoapException] when the
     * registration gets no response or a Reset, or, under message security, only a response that could not be
     * verified ([CoapException.Reason.UNVERIFIED_RESPONSE]). Once established, the observation ignores such
     * responses, but for one to the registration that it sends again: they neither end it nor reach the collectors
     * (ADR 0008).
     *
     * Over UDP a server that restarted or that is gone says nothing. So the observation registers again when its state got
     * older than its Max-Age ([CoapClientConfig.renewObservations]), and when the application says that the network changed
     * ([CoapEndpoint.networkChanged]). Then the flow goes on with what is new, or fails with
     * [CoapException.Reason.TRANSMISSION_TIMEOUT] or [CoapException.Reason.RESPONSE_TIMEOUT] when the server does not answer.
     * [observeWithRetry] goes on after such a failure.
     *
     * A large representation is downloaded block by block (RFC 7959 §2.6). When that fails because a request got no
     * answer or an error, or the resource changed again and again, the observation goes on: after a pause it downloads the newest
     * notification, or the same one again, and reports `EndpointEvent.PartialBodyDropped`. The fifth such failure in a
     * row ends the flow with a [CoapException].
     *
     * Collectors of the same target share one registration (RFC 7641 §3.1), and two FETCH requests have the same
     * target only when their bodies are equal too (RFC 8132 §2). A GET with a body shares with none. When the last
     * collector stops, the observation is cancelled as [CoapClientConfig.observeCancellation] says. A slow collector
     * misses intermediate notifications rather than holding up the client. Once message security uses another context, a
     * new collector gets a registration of its own, while the ones before stay with the old context until they stop.
     *
     * With [CoapClientConfig.qBlock] on and a server that supports it, notification bodies come in Q-Block2
     * (RFC 9177 §4.5) and each is emitted once, whole; a FETCH registration whose body needs blocks is
     * uploaded in Q-Block1 and, when cancelled, forgets its token instead of deregistering. Under message
     * security ([CoapClientConfig.security]) that takes [QBlockClientConfig.withMessageSecurity], and the
     * security layer orders the notifications, taking the blocks of a body in any order (RFC 8613 §4.1.3.5.2,
     * §7.4.1); otherwise observations keep RFC 7959.
     *
     * Without Q-Block the body of a FETCH has to fit one message to be observed: the flow fails with
     * [CoapException.Reason.MESSAGE_TOO_LARGE] otherwise, since only the last block of an upload could register, with
     * a body the server then has to keep.
     */
    public fun observe(request: CoapRequest): Flow<CoapResponse> = flow {
        require(request.method == CoapCode.GET || request.method == CoapCode.FETCH) { "Only GET and FETCH can be observed" }
        requireResponse(request)
        requireNoProxyOption(request)
        val peer = resolve(request.uri)
        val registration = toldApart(message(request, peer).toBuilder().options { observe(0) }.build())
        val observation = acquire(peer, registration, request.isConfirmable, mayUseQBlock = !request.avoidsQBlock)
        var last: CoapResponse? = null
        try {
            emitAll(
                observation.events.transformWhile { event ->
                    when (event) {
                        is ClientObservation.Event.Notification -> {
                            // No news may be news to a collector that is late, or so slow that it missed some.
                            if (event.isNews || last?.isSameStateAs(event.response) != true) emit(event.response)
                            last = event.response
                            true
                        }
                        is ClientObservation.Event.Final -> {
                            emit(event.response)
                            false
                        }
                        is ClientObservation.Event.Failure -> throw event.cause
                    }
                },
            )
        } finally {
            // A cancelled collector must still count itself out, or the observation never stops.
            withContext(NonCancellable) { release(observation) }
        }
    }

    /** Observes [uri] with GET; see [observe]. */
    public fun observe(uri: CoapUri, configure: CoapRequest.Builder.() -> Unit = {}): Flow<CoapResponse> =
        observe(CoapRequest.Builder(CoapCode.GET, uri).apply(configure).build())

    /** Observes the CoAP URI [uri] with GET; see [observe]. */
    public fun observe(uri: String, configure: CoapRequest.Builder.() -> Unit = {}): Flow<CoapResponse> =
        observe(CoapUri.parse(uri), configure)

    /**
     * CoAP ping of the server at [uri], or of [CoapClientConfig.proxy] when there is one, since a ping goes no further than
     * the next hop: an Empty Confirmable message over UDP (RFC 7252 §4.3), true if it
     * answered with a Reset (or ACK); a Ping over a reliable transport (RFC 8323 §5.4), true if the Pong came.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun ping(uri: CoapUri): Boolean = endpoint.ping(resolve(uri))

    /** CoAP ping of the server at the CoAP URI [uri]. */
    @Throws(KcoapException::class, IllegalArgumentException::class, CancellationException::class)
    public suspend fun ping(uri: String): Boolean = ping(CoapUri.parse(uri))

    /**
     * Resource discovery (RFC 6690 §4): GETs `/.well-known/core` from [server] (any URI of the server; its
     * path is replaced), with [query] as RFC 6690 §4.1 filter such as `rt=temperature-c`, and parses it. The
     * links are the server's input: their targets are text, and mostly relative to the root of the
     * server (RFC 6690 §2.1), so read them with [CoapUri.resolveOrNull] on its URI without a path.
     *
     * @throws CoapException with [CoapException.Reason.BAD_RESPONSE] unless the answer is 2.05 link format; for a
     *   malformed document, its message says where, and the parser's exception is its cause.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun discover(server: CoapUri, query: String? = null): List<WebLink> {
        val uri = CoapUri(server.scheme, server.host, server.port, listOf(".well-known", "core"), listOfNotNull(query))
        val response = get(uri) { accept(ContentFormat.LINK_FORMAT) }
        if (response.code != CoapCode.CONTENT) {
            throw CoapException("Discovery answered ${response.code}", CoapException.Reason.BAD_RESPONSE)
        }
        // The server's document is peer input: its malformation is a bad response, translated here with the reason.
        return try {
            LinkFormat.parse(response.payloadAsText())
        } catch (e: IllegalArgumentException) {
            throw CoapException("Discovery returned no valid link format: ${e.message}", CoapException.Reason.BAD_RESPONSE, e)
        }
    }

    /** Resource discovery at the server of the CoAP URI [server]; see [discover]. */
    @Throws(KcoapException::class, IllegalArgumentException::class, CancellationException::class)
    public suspend fun discover(server: String, query: String? = null): List<WebLink> = discover(CoapUri.parse(server), query)

    /**
     * Forgets every response [CoapClientConfig.responseCache] keeps, those of requests under way included; without a cache it
     * does nothing. For when the application knows more than Max-Age says: a user signed out, a right was withdrawn, or
     * the device was asleep, whose clock may not have counted that time.
     */
    public suspend fun clearCache() {
        caching?.store?.clear()
    }

    /** Closes the endpoint if the client created it. */
    public suspend fun close() {
        if (ownsEndpoint) endpoint.close()
    }

    // ---------------------------------------------------------------- internals

    /**
     * Sends [message], with [body] in place of its payload if not null, past the cache, and returns its whole response.
     * While another request of this endpoint for the same thing is under way, it carries a Request-Tag from the first message to the last ([RequestTags]), also when
     * that first message holds the whole request: the server keeps an answer in blocks under the options of the request
     * it answers. A server that does not know the option ignores it (RFC 7252 §5.4.1).
     *
     * GETs do without. They ask for the same representation, which the server then keeps once for all of them. Only one
     * that has a body is [told apart][toldApart].
     */
    internal suspend fun send(
        peer: Endpoint,
        message: CoapMessage,
        confirmable: Boolean,
        mayUseQBlock: Boolean = true,
        body: BodySource? = null,
    ): CoapResponse = withTag(peer, message) {
        qBlock?.takeIf { mayUseQBlock }?.send(peer, it, confirmable, body)
            ?: blockwise.send(peer, it, confirmable, body)
    }

    /**
     * Like [send], for a [message] that [wants no response][wantsNoResponse]. Without one the operation did not conclude,
     * for which "an empty Acknowledgement (ACK) is insufficient" (RFC 9175 §3.5.1), so its key is held.
     */
    internal suspend fun sendSilently(peer: Endpoint, message: CoapMessage, confirmable: Boolean): CoapResponse? =
        withTag(peer, message) { blockwise.sendOrNull(peer, it, confirmable) }

    /**
     * Has [send] send [message] with the Request-Tag it needs. Without [isOneCall] that sees to it itself that its requests
     * go out in one context ([asOneCall]), and what it makes of a request that failed is its own business: one of them may
     * still arrive, for all that is known here.
     */
    private suspend fun <R> withTag(
        peer: Endpoint,
        message: CoapMessage,
        isOneCall: Boolean = true,
        send: suspend (CoapMessage) -> R,
    ): R {
        if (message.code == CoapCode.GET) return asOneCall(isOneCall) { send(toldApart(message)) }
        val key = OperationKey.ofUpload(peer, message)
        val tag = endpoint.requestTags.acquire(key, endpoint.now())
        var isConcluded = false
        try {
            val tagged = if (tag == null) message else message.toBuilder().options { requestTag(tag) }.build()
            return asOneCall(isOneCall) { send(tagged) }.also { isConcluded = isOneCall && it != null }
        } catch (e: CoapException) {
            isConcluded = isOneCall && e.reason in AFTER_EVERY_ANSWER
            throw e
        } finally {
            // A cancelled request must still settle what becomes of the absent option.
            withContext(NonCancellable) {
                val lifetime = endpoint.parameters.exchangeLifetime
                endpoint.requestTags.release(key, tag, isConcluded, endpoint.now(), lifetime)
            }
        }
    }

    /**
     * [message], and if it is a GET with a body, with a Request-Tag of its own. RFC 7252 gives such a body no meaning,
     * but a server may, and then answers with something else than to a GET without, or with another body. Its key does
     * not say so, and those without do not either, so this one always has a tag. A proxy needs that most: it
     * "forwards operations with the same cache-key options but possibly different payloads" (RFC 9175 §3.5.2).
     */
    internal suspend fun toldApart(message: CoapMessage): CoapMessage {
        if (message.code != CoapCode.GET || message.payloadSize == 0) return message
        val tag = endpoint.requestTags.fresh()
        return message.toBuilder().options { requestTag(tag) }.build()
    }

    /** Runs [send], whose requests all go out under message security, in one context, once one did ([ProtectedCall]). */
    private suspend fun <R> asOneCall(isOneCall: Boolean, send: suspend () -> R): R =
        if (config.security == null || !isOneCall) send() else withContext(ProtectedCall()) { send() }

    /**
     * The peer for [target], which [CoapClientConfig.proxy] is when there is one, through [CoapClientConfig.resolver], with
     * its failures translated as its contract
     * says ([resolvePeer]): a host that cannot be resolved is [CoapException.Reason.UNRESOLVED_HOST], whatever the
     * resolver threw, and only the caller's cancellation passes as one.
     *
     * Nothing is looked up on a closed endpoint, where the call fails like [CoapEndpoint.closeCause] at once, nor
     * for a URI whose scheme needs channel security the endpoint does not run, since its request would go out in
     * plaintext; such a call fails closed with [CoapException.Reason.TRANSPORT_UNAVAILABLE]. That is every `coaps`
     * URI: without DTLS (RFC 7252 §9.1) it would break RFC 7252 §6.2. A `coaps+tcp` or `coaps+ws` URI needs TLS
     * (RFC 8323 §9), and goes ahead only when a connector or listener of the endpoint serves its scheme, which is
     * the transport's word that it runs TLS; and the resolver must then map it to a TLS peer, or the call fails
     * the same way before anything is sent.
     *
     * With a proxy all this is said of its URI. For a [target] whose scheme is secure "the request towards the proxy
     * SHOULD be sent using DTLS except where equivalent lower-layer security is used" (RFC 7252 §5.7).
     */
    private suspend fun resolve(target: CoapUri): Endpoint {
        endpoint.closeCause?.let { throw endpoint.closedError(it) }
        val uri = config.proxy ?: target
        if (target.scheme.security != ChannelSecurityKind.NONE && uri.scheme.security == ChannelSecurityKind.NONE) {
            throw CoapException(
                "A ${target.scheme.scheme} URI needs a proxy that is reached over TLS (RFC 7252 §5.7), " +
                    "not ${uri.scheme.scheme}; nothing was sent",
                CoapException.Reason.TRANSPORT_UNAVAILABLE,
            )
        }
        when (uri.scheme.security) {
            ChannelSecurityKind.DTLS -> throw CoapException(
                "${uri.scheme.scheme} needs DTLS (RFC 7252 §9.1), which this endpoint does not have; nothing was sent to ${uri.host}",
                CoapException.Reason.TRANSPORT_UNAVAILABLE,
            )
            ChannelSecurityKind.TLS -> if (!endpoint.servesConnections(uri.scheme)) {
                throw CoapException(
                    "${uri.scheme.scheme} needs TLS (RFC 8323 §9), which no connector or listener of this endpoint runs; " +
                        "nothing was sent to ${uri.host}",
                    CoapException.Reason.TRANSPORT_UNAVAILABLE,
                )
            }
            ChannelSecurityKind.NONE -> Unit
        }
        val peer = resolvePeer(uri)
        if (uri.scheme.security == ChannelSecurityKind.TLS && !peer.usesTls()) {
            throw CoapException(
                "The resolver mapped the ${uri.scheme.scheme} URI of ${uri.host} to $peer, which is not reached over TLS " +
                    "(RFC 8323 §9); nothing was sent",
                CoapException.Reason.TRANSPORT_UNAVAILABLE,
            )
        }
        return peer
    }

    /** Whether [this] peer is reached over TLS: `coaps+tcp` or `coaps+ws`. */
    private fun Endpoint.usesTls(): Boolean = when (this) {
        is Endpoint.Tcp -> usesTls
        is Endpoint.WebSocket -> usesTls
        is Endpoint.Udp, is Endpoint.Secure, is Endpoint.Opaque -> false
    }

    /**
     * The request message for [peer] without token and Message ID: URI options (RFC 7252 §6.4), options, body. To a proxy
     * it has Proxy-Scheme beside the Uri-* options, never Proxy-Uri (§5.10.2): the two say the same, and message security
     * has to take a Proxy-Uri apart anyway (RFC 8613 §4.1.3.3).
     */
    private fun message(request: CoapRequest, peer: Endpoint): CoapMessage = CoapMessage.request(request.method) {
        options {
            if (config.proxy != null) proxyScheme(request.uri.scheme.scheme)
            addAll(request.uri.optionsFor(peer))
            addAll(request.options)
        }
        payload = request.payload
    }

    /** Steps 5 and 7: the authority of this URI is named where [peer], maybe a proxy, has another one. */
    private fun CoapUri.optionsFor(peer: Endpoint): OptionSet {
        val (host, port) = peer.authority()
            // A server that has no authority is taken for the one of the URI. A proxy has to be told: nothing is equal.
            ?: return if (config.proxy == null) toOptions() else toOptions(destinationHost = "", destinationPort = 0)
        return toOptions(host, port)
    }

    /**
     * One request and its response, without block-wise processing: the exchange layer, message security,
     * and the Echo retry of RFC 9175 §2.3. Under message security the response is a verified one: an unverified
     * answer ends the exchange with [CoapException.Reason.UNVERIFIED_RESPONSE] before anything here sees it, so
     * neither the Echo retry nor the block-wise decisions of the callers act on it (ADR 0008).
     *
     * [carried] keeps the Echo value between the exchanges of one upload.
     */
    internal suspend fun exchange(
        peer: Endpoint,
        request: CoapMessage,
        confirmable: Boolean,
        isRecognized: (Int) -> Boolean = this.isRecognized,
        carried: CarriedEcho? = null,
        security: ClientMessageSecurity? = config.security,
    ): CoapMessage = checkNotNull(exchangeOrNull(peer, request, confirmable, isRecognized, carried, security)) {
        "No response was wanted"
    }

    /** Like [exchange], but null for a [request] that [wants no response][wantsNoResponse] and got none. */
    internal suspend fun exchangeOrNull(
        peer: Endpoint,
        request: CoapMessage,
        confirmable: Boolean,
        isRecognized: (Int) -> Boolean = this.isRecognized,
        carried: CarriedEcho? = null,
        security: ClientMessageSecurity? = config.security,
    ): CoapMessage? {
        val mode = if (request.options.wantsNoResponse) ResponseMode.Unwanted else ResponseMode.Single
        var echo = carried?.echo ?: keptEcho(peer, request).also { carried?.echo = it }
        if (mode == ResponseMode.Unwanted && !confirmable && security == null && mayAskForAddress(peer)) {
            sendOverhearing(peer, request, isRecognized, echo)
            return null
        }
        var repeats = 0
        while (true) {
            val exchange = openExchange(
                peer, request, confirmable, mode, isRecognized = isRecognized, echo = echo, security = security,
            )
            val response = if (mode == ResponseMode.Single) {
                endpoint.awaitResponse(exchange, requestTimeout)
            } else {
                endpoint.awaitArrival(exchange, requestTimeout) ?: return null
            }
            echo = echoToReturn(exchange, response, repeats) ?: return response
            log.debug { "4.01 with Echo from $peer; repeating the request with it" }
            carried?.echo = echo
            repeats++
        }
    }

    /**
     * Whether [peer] may answer a request that wants no response all the same, to find out if the client receives at
     * its address: a proxy that did not forward it, which a `ForwardProxy` with `verifiesClientAddresses` is.
     */
    private fun mayAskForAddress(peer: Endpoint): Boolean =
        config.proxy != null && config.echoRetry && !endpoint.capabilities(peer).verifiesAddress

    /**
     * Sends the Non-confirmable [request], which wants no response, and returns once it went out. If its peer asks for
     * an Echo value in the time that a Confirmable one would wait for its ACK, the request goes out once more with
     * that, or it would be lost, and every later one too.
     */
    private suspend fun sendOverhearing(
        peer: Endpoint,
        request: CoapMessage,
        isRecognized: (Int) -> Boolean,
        echo: BoundEcho?,
    ) {
        val mode = ResponseMode.Overheard(CompletableDeferred())
        val exchange = openExchange(
            peer, request, confirmable = false, mode, isRecognized = isRecognized, echo = echo, security = null,
        )
        var early: ChannelResult<CoapMessage>? = null
        try {
            withTimeoutOrNull(requestTimeout) {
                select<Unit> {
                    mode.wentOut.onAwait { }
                    exchange.onReceiveCatching { early = it }
                }
            } ?: throw exchange.responseTimeout(requestTimeout)
            early?.exceptionOrNull()?.let { throw it }
        } catch (e: Throwable) {
            withContext(NonCancellable) { exchange.cancel() }
            throw e
        }
        endpoint.launchGuarded("repeat an update with the Echo value it was asked for") {
            val wait = endpoint.parameters.run { ackTimeout * ackRandomFactor }
            val response = try {
                (early ?: withTimeoutOrNull(wait) { exchange.receiveCatching() })?.getOrNull()
            } finally {
                withContext(NonCancellable) { exchange.finish() }
            }
            val asked = response?.let { echoToReturn(exchange, it, repeats = 0) } ?: return@launchGuarded
            try {
                openExchange(
                    peer, request, confirmable = false, ResponseMode.Unwanted, isRecognized = isRecognized,
                    echo = asked, security = null,
                )
            } catch (e: CoapException) {
                log.debug { "An update to $peer was not repeated with the Echo value it was asked for: ${e.message}" }
            }
        }
    }

    /**
     * What protects the requests that belong to the one [protection] protected, whatever the context is by now
     * ([SameContextSecurity]): nothing when that one went out without.
     */
    internal fun securityOf(protection: ProtectedRequest?, isLast: Boolean = false): ClientMessageSecurity? =
        config.security?.let { current -> protection?.let { SameContextSecurity(it, current, isLast) } }

    /** A value that the server of [request], which goes to [peer], sent before asking for one ([EchoMemory]). */
    internal fun keptEcho(peer: Endpoint, request: CoapMessage): BoundEcho? =
        if (config.echoRetry) echoes.take(peer, request) else null

    /**
     * The Echo value to repeat the request of [exchange] with, which [response] answered (RFC 9175 §2.3), or null when
     * the response is the request's; a value in that is kept for the next one ([keptEcho]).
     *
     * [repeats] is how often the request was repeated already: twice at most, since a server may ask on two layers, as
     * one with OSCORE does after a restart (RFC 8613 Appendix B.1.2) for a resource that wants fresh requests; and not
     * when it asks for the value it just got, which it will not take the next time either. A repeat is safe for POST
     * and PATCH as well: with this answer the request was not processed.
     */
    internal fun echoToReturn(exchange: ClientExchange, response: CoapMessage, repeats: Int): BoundEcho? {
        if (!config.echoRetry) return null
        val echo = exchange.echoOf(response) ?: return null
        if (response.code != CoapCode.UNAUTHORIZED) {
            echoes.keep(echo)
            return null
        }
        return echo.takeUnless { repeats >= MAX_ECHO_REPEATS || it.value.contentEquals(exchange.sentEcho) }
    }

    /**
     * What one message to [peer] may be. This opens its connection if needed, within [requestTimeout] like
     * [openExchange], since a server that cannot be reached may take much longer to say nothing.
     */
    internal suspend fun limits(peer: Endpoint): MessageLimits = withTimeoutOrNull(requestTimeout) { endpoint.limits(peer) }
        ?: throw CoapException("The connection to $peer did not open within $requestTimeout", CoapException.Reason.RESPONSE_TIMEOUT)

    /**
     * Sends [request] within [requestTimeout] and returns its exchange; the wait for the response is not part of it. A
     * request may have to wait before it goes out: for the connection to open, for one whose server stopped reading, or
     * for message security, whose own requests and waits are not counted ([SendLimit]). None of these ends by itself in
     * time. On a datagram link it does not wait for its NSTART slot (RFC 7252 §4.7) here, but with its response.
     *
     * @throws CoapException with [CoapException.Reason.RESPONSE_TIMEOUT] when it did not go out; nothing is left of it.
     */
    internal suspend fun openExchange(
        peer: Endpoint,
        request: CoapMessage,
        confirmable: Boolean,
        mode: ResponseMode,
        token: ByteArray? = null,
        pacing: Pacing = Pacing.PerMessage,
        isRecognized: (Int) -> Boolean = this.isRecognized,
        echo: BoundEcho? = null,
        security: ClientMessageSecurity? = config.security,
    ): ClientExchange = try {
        openOnce(peer, request, confirmable, mode, token, pacing, isRecognized, echo, security)
    } catch (e: CoapException) {
        // Nothing went out. A value nobody asked for must not fail a request that fits without it.
        if (echo?.isOptional != true || e.reason != CoapException.Reason.MESSAGE_TOO_LARGE) throw e
        openOnce(peer, request, confirmable, mode, token, pacing, isRecognized, echo = null, security)
    }

    private suspend fun openOnce(
        peer: Endpoint,
        request: CoapMessage,
        confirmable: Boolean,
        mode: ResponseMode,
        token: ByteArray?,
        pacing: Pacing,
        isRecognized: (Int) -> Boolean,
        echo: BoundEcho?,
        security: ClientMessageSecurity?,
    ): ClientExchange {
        currentCoroutineContext()[SentMessages]?.onMessage?.invoke()
        // Kept here too: the timeout or a cancellation may strike when the exchange is open but not returned yet.
        var opened: ClientExchange? = null
        val isForSecurity = currentCoroutineContext()[SendLimit] != null
        val call = currentCoroutineContext()[ProtectedCall]
        val protection = security?.let { call?.under(it) ?: it }
        val open = suspend {
            opened = endpoint.openExchange(
                peer, request, confirmable, protection, mode, token, pacing, isRecognized, isForSecurity,
                echo,
            )
        }
        try {
            if (security == null) {
                withTimeoutOrNull(requestTimeout) { open() }
            } else {
                SendLimit(requestTimeout).run(open)
            }
        } catch (e: Throwable) {
            withContext(NonCancellable) { opened?.cancel() }
            throw e
        }
        val exchange = opened ?: throw CoapException(
            "The request to $peer could not be sent within $requestTimeout",
            CoapException.Reason.RESPONSE_TIMEOUT,
        )
        // Only for this client's own calls: one without a cache may be sending for the security layer of a call that has a witness.
        if (caching != null) currentCoroutineContext()[ScopeWitness]?.saw(exchange.protectedRequest)
        return exchange
    }

    /**
     * Lets message security bring [peer] what it needs before the Q-Block body of [request]
     * ([dev.kcoap.coap.security.ClientMessageSecurity.prepareBody]), within the same limit as [openExchange]. With
     * [mayWait] false it only asks whether [peer] is ready, which is the answer.
     *
     * @throws CoapException with [CoapException.Reason.RESPONSE_TIMEOUT] when that took too long, or with
     *   [CoapException.Reason.SECURITY] when it failed.
     */
    internal suspend fun prepareBody(peer: Endpoint, request: CoapMessage, mayWait: Boolean): Boolean {
        val security = config.security ?: return true
        var isReady: Boolean? = null
        SendLimit(requestTimeout).run { isReady = endpoint.prepareBody(security, request, peer, mayWait) }
        return isReady ?: throw CoapException(
            "Message security was not ready for a body to $peer within $requestTimeout",
            CoapException.Reason.RESPONSE_TIMEOUT,
        )
    }

    /** The observation that [registration] asks for, shared by its collectors (RFC 7641 §3.1) and started if need be. */
    private suspend fun acquire(
        peer: Endpoint,
        registration: CoapMessage,
        confirmable: Boolean,
        mayUseQBlock: Boolean,
    ): ClientObservation = checkNotNull(
        acquire(peer, registration, confirmable, identity = null, holder = null, mayUseQBlock) { emptyList() },
    ) { "Nothing limits a client's own observations" }

    /**
     * The observation that [registration] asks for on behalf of [identity], which shares none with another; null when
     * it would be a new one and there is no room. [makeRoom], asked about those there are, says which ones end for
     * it and with what failure, or null when none may. The caller [releases][release] it for the same [holder].
     */
    internal suspend fun acquire(
        peer: Endpoint,
        registration: CoapMessage,
        confirmable: Boolean,
        identity: Any?,
        holder: Any?,
        mayUseQBlock: Boolean = true,
        makeRoom: (Collection<ClientObservation>) -> List<Pair<ClientObservation, CoapException>>?,
    ): ClientObservation? {
        val operation = OperationKey.of(peer, identity, registration)
        val key = ClientObservation.Key(operation, scopeNow(peer, registration))
        return observationLock.withLock {
            val existing = observations[key]
            if (existing == null) {
                for ((other, cause) in makeRoom(observations.values) ?: return@withLock null) {
                    observations.remove(other.key)
                    other.giveWay(cause)
                }
            }
            val logger = loggerFor(peer, registration)
            val qBlock = qBlock.takeIf { mayUseQBlock }
            val observation = existing ?: ClientObservation(this, peer, key, registration, confirmable, qBlock, logger).also {
                observations[key] = it
                observationsHeld = observations.size
                it.start()
            }
            observation.subscribers++
            if (holder != null) observation.holders += holder
            observation
        }
    }

    internal suspend fun release(observation: ClientObservation, holder: Any? = null) {
        val last = observationLock.withLock {
            observation.subscribers--
            if (holder != null) observation.holders -= holder
            val last = observation.subscribers == 0
            if (last && observations[observation.key] === observation) observations.remove(observation.key)
            observationsHeld = observations.size
            last
        }
        if (last) observation.stop()
    }

    /** Later collectors do not join [observation]: it ended. */
    internal suspend fun stopSharing(observation: ClientObservation) {
        observationLock.withLock {
            if (observations[observation.key] === observation) observations.remove(observation.key)
            observationsHeld = observations.size
        }
    }

    /**
     * The registration of [observation] went out in [scope]: later collectors join it there and no more where it was
     * looked up. Nobody else joins it when another one has that place by now.
     */
    internal suspend fun shareIn(observation: ClientObservation, scope: CacheScope) {
        observationLock.withLock {
            if (observations[observation.key] !== observation) return
            observations.remove(observation.key)
            val key = observation.key.copy(scope = scope)
            if (key in observations) return
            observation.key = key
            observations[key] = observation
        }
    }

    /**
     * What names the context that [message] would go out in now ([CoapEndpoint.scopeNow]). Message security has as long
     * for the answer as a request has to go out, so that it holds no call for ever; after that there is no name.
     */
    internal suspend fun scopeNow(peer: Endpoint, message: CoapMessage): CacheScope? =
        withTimeoutOrNull(requestTimeout) { endpoint.scopeNow(config.security, message, peer) }

    /** Registrations the client keeps, for tests. */
    internal suspend fun observationCount(): Int = observationLock.withLock { observations.size }

    override fun toString(): String = "CoapClient($endpoint)"

    private companion object {
        const val MAX_ECHO_REPEATS = 2

        val PROXY_OPTIONS = setOf(CoapOptions.PROXY_URI.number, CoapOptions.PROXY_SCHEME.number)

        /**
         * How a request fails although each of its messages was answered: over what an answer said, or since the next message
         * could not be sent. Whatever else fails it leaves one that may still arrive (RFC 9175 §3.5.1).
         */
        val AFTER_EVERY_ANSWER = setOf(CoapException.Reason.BLOCKWISE_FAILED, CoapException.Reason.MESSAGE_TOO_LARGE)

        /** The methods whose body has a meaning (RFC 7252 §5.8, RFC 8132), and those that need a format for it. */
        val METHODS_WITH_BODY = setOf(CoapCode.POST, CoapCode.PUT, CoapCode.FETCH, CoapCode.PATCH, CoapCode.IPATCH)
        val METHODS_WITH_FORMAT = setOf(CoapCode.PATCH, CoapCode.IPATCH)
    }
}
