package dev.kcoap.coap.client

import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.common.KcoapException
import dev.kcoap.transport.ChannelSecurityKind
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.IpLiteral
import dev.kcoap.transport.TransportKind
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Duration

/**
 * How a [CoapClient] sends requests.
 *
 * Build one with the DSL, `CoapClientConfig { requestTimeout = 5.seconds }`, or with a [Builder]
 * (`CoapClientConfig.Builder()`, set its properties, `build()`), which reads the same from Swift; [Default] has
 * every default, and [toBuilder] starts from an existing configuration. The configuration itself is immutable,
 * and every value is checked when it is built. Options added later go into the builder, so code that builds a
 * configuration keeps compiling, and compiled code keeps linking.
 */
public class CoapClientConfig private constructor(builder: Builder) {

    /**
     * Message security (OSCORE) for outgoing requests, called below block-wise and Observe and above the
     * messaging layer (RFC 8613 Figure 1); null sends requests unprotected.
     */
    public val security: ClientMessageSecurity? = builder.messageSecurity

    /**
     * The forward-proxy that every request of the client goes to (RFC 7252 §5.7.2), or null, the default, to send each to
     * the server its URI names. It has a scheme, a host and a port, and nothing else; the scheme says how to reach the
     * proxy, whatever the one of the request's URI is:
     *
     * ```
     * val client = CoapClient(listOf(KtorWebSocketConnector()), scope, CoapClientConfig {
     *     proxy = CoapUri.parse("coaps+ws://gateway.example.org")
     * })
     * client.get("coap://[2001:db8::7]/lights") // the gateway asks the device, over UDP
     * ```
     *
     * A request then has Proxy-Scheme and says in Uri-Host and Uri-Port where they differ from the proxy's (§6.4). The
     * proxy looks the host up, so a name needs no [resolver] here. A request with a Proxy-Uri or Proxy-Scheme of its own
     * is an [IllegalArgumentException]. One to a `coaps`, `coaps+tcp` or `coaps+ws` URI needs a proxy that is reached
     * over TLS, and fails with [CoapException.Reason.TRANSPORT_UNAVAILABLE] otherwise.
     *
     * **The proxy reads and can change everything** unless [security] protects it end to end: OSCORE leaves the proxy the
     * host and port only (RFC 8613 §4.1.3.3). The context is the one of the server, never of the proxy, so choose it by
     * [dev.kcoap.coap.security.proxiedOrigin].
     *
     * [CoapClient.ping] asks the proxy, since a ping goes no further. [qBlock] stays off, since a proxy that does not know
     * those options must refuse them (RFC 9177 §4.1). For servers with and without a proxy, make two clients on one
     * [dev.kcoap.coap.stack.CoapEndpoint].
     */
    public val proxy: CoapUri? = builder.nextHop

    /**
     * How long to wait for the response to one request (one block), measured from sending; null waits
     * EXCHANGE_LIFETIME. A Confirmable request without ACK fails earlier, after MAX_TRANSMIT_WAIT. Over UDP and DTLS a
     * request also waits, within this time, for earlier ones to the same peer, of which only NSTART (RFC 7252 §4.7) are
     * under way at a time.
     *
     * A request that cannot be sent at once has as long again before that, once for its connection to open and once to go
     * out: a server may not read, and message security may hang before it has protected the request, in its sequence
     * number store for example. Each wait ends in [CoapException.Reason.RESPONSE_TIMEOUT].
     *
     * Not counted is what message security sends itself, or waits for, before the request goes out. With EDHOC +
     * OSCORE (RFC 9668) the first request after the handshake may let EDHOC message_3 go ahead, each block of which has
     * this timeout, and the requests beside it wait until it has ended. So these calls take longer; put one that must
     * end by a certain time into a `withTimeout`.
     */
    public val requestTimeout: Duration? = builder.requestTimeout

    /**
     * The block size the client prefers, 16..1024: Block1 uploads use it, and setting it turns on early
     * negotiation, so every request without a body proposes it as the Block2 size of the response (RFC 7959
     * §2.4); a server may still choose smaller blocks. Null, the default, uses the largest size the datagram (or
     * the server's Max-Message-Size, with BERT where both sides indicated it, RFC 8323 §6) fits and lets the
     * server choose the response block size. Set, it also turns BERT off. The server's counterpart is its upper
     * bound `CoapServerConfig.maxBlockSize`.
     */
    public val preferredBlockSize: Int? = builder.preferredBlockSize

    /**
     * The largest body assembled from Block2 transfers. [CoapClient.download] is not bound by it, except by how much may wait
     * for the application with Q-Block2, and [StreamedResponse.toResponse].
     */
    public val maxResponseBodySize: Int = builder.maxResponseBodySize

    /**
     * Turns the host of a URI into a transport [Endpoint]; [EndpointResolver.Default] takes IP literals for
     * every scheme and passes host names to the connectors of RFC 8323 schemes.
     */
    public val resolver: EndpointResolver = builder.resolver

    /**
     * What a cancelled observation does (RFC 7641 §3.6). Over reliable transports the client always
     * deregisters (RFC 8323 §7.4).
     */
    public val observeCancellation: ObserveCancellation = builder.observeCancellation

    /**
     * Whether an observation over UDP registers again when nothing came until its state got older than its Max-Age
     * (RFC 7641 §3.3.1). A server that restarted, or dropped the client, says nothing, so without this its observers wait
     * for ever; with it the observation goes on, or fails when the server does not answer.
     *
     * Each registration is a request and its answer, 5 to 15 seconds after the Max-Age of the last notification and never
     * more than once a minute. So a resource that changes rarely spares its observers that, and their batteries, with a
     * long Max-Age; without the option it is 60 seconds (RFC 7252 §5.10.5). A large representation is downloaded again
     * each time, but not before ten times as long passed as the last download took. An answer that says nothing new does
     * not reach the collectors.
     *
     * It is not for connections, which tell when they end (RFC 8323 Appendix A.3): there
     * [dev.kcoap.coap.stack.ReliableTransportConfig.keepAliveInterval] finds out about a server that is gone. Nor is it for
     * an observation that [qBlock] carries.
     */
    public val renewObservations: Boolean = builder.renewObservations

    /**
     * Whether a 4.01 with Echo is answered by repeating the request with that Echo value (RFC 9175 §2.3: SHOULD), at
     * most twice and never with the value the request just had. The blocks of one upload go on with the last value, and
     * the next request to a server returns the one that came with its last response. A value goes only to the endpoint
     * and the security association it came from. When false, Echo is left to the application.
     */
    public val echoRetry: Boolean = builder.echoRetry

    /** Bytes kept free in each message for [security]'s overhead when choosing block sizes. */
    public val securityReserve: Int = builder.securityReserve

    /**
     * Whether and how requests use Q-Block (RFC 9177) instead of RFC 7959; off by default, and always off with a [proxy].
     * [preferredBlockSize] and [maxResponseBodySize] apply to Q-Block bodies too.
     */
    public val qBlock: QBlockClientConfig = builder.qBlock

    /**
     * Keeps responses to GET and FETCH for later requests (RFC 7252 §5.6), or null, the default, to ask the server every
     * time: a response from the cache may be as old as its Max-Age.
     */
    public val responseCache: ResponseCacheConfig? = builder.responseCache

    init {
        require(requestTimeout == null || requestTimeout.isPositive()) { "Request timeout must be positive: $requestTimeout" }
        val blockSize = preferredBlockSize
        require(blockSize == null || blockSize in 16..1024 && blockSize and (blockSize - 1) == 0) {
            "Block size must be a power of two in 16..1024: $blockSize"
        }
        require(maxResponseBodySize > 0) { "Maximum response body size must be positive" }
        require(securityReserve >= 0) { "Security reserve must not be negative" }
        require(proxy == null || (proxy.pathSegments + proxy.querySegments).isEmpty()) {
            "A proxy has a scheme, a host and a port, but no path or query: $proxy"
        }
    }

    /** A [Builder] holding this configuration's values, to build a changed copy. */
    public fun toBuilder(): Builder = Builder(this)

    /**
     * Collects the values of a [CoapClientConfig]; every property starts at its default, documented on the
     * property of the same name. Not thread safe: build on one thread, then share the configuration.
     */
    public class Builder public constructor() {
        /**
         * See [CoapClientConfig.security]. Default: null, requests go unprotected.
         *
         * Write only. In the DSL block `security` is this option, on both sides of the `=`, so `security = security`
         * with a property of your class would leave every request unprotected. It does not compile; name your value:
         * `security = this@YourClass.security`.
         */
        public var security: ClientMessageSecurity?
            @Deprecated(
                "Write only: `security` is the option itself here. Name your value: this@YourClass.security",
                level = DeprecationLevel.ERROR,
            )
            get() = messageSecurity
            set(value) {
                messageSecurity = value
            }

        /** What [security] was set to, for [CoapClientConfig]. */
        internal var messageSecurity: ClientMessageSecurity? = null
            private set

        /**
         * See [CoapClientConfig.proxy]. Default: null, no proxy.
         *
         * Write only, as [security] is: `proxy = proxy` in this block would send everything past the proxy. Name your
         * value: `proxy = this@YourClass.proxy`.
         */
        public var proxy: CoapUri?
            @Deprecated(
                "Write only: `proxy` is the option itself here. Name your value: this@YourClass.proxy",
                level = DeprecationLevel.ERROR,
            )
            get() = nextHop
            set(value) {
                nextHop = value
            }

        /** What [proxy] was set to, for [CoapClientConfig]. */
        internal var nextHop: CoapUri? = null
            private set

        /** See [CoapClientConfig.requestTimeout]. Default: null, EXCHANGE_LIFETIME. */
        public var requestTimeout: Duration? = null

        /** See [CoapClientConfig.preferredBlockSize]. Default: null, the largest size that fits. */
        public var preferredBlockSize: Int? = null

        /** See [CoapClientConfig.maxResponseBodySize]. Default: 1 MiB. */
        public var maxResponseBodySize: Int = DEFAULT_MAX_RESPONSE_BODY_SIZE

        /** See [CoapClientConfig.resolver]. Default: [EndpointResolver.Default]. */
        public var resolver: EndpointResolver = EndpointResolver.Default

        /** See [CoapClientConfig.observeCancellation]. Default: [ObserveCancellation.DEREGISTER]. */
        public var observeCancellation: ObserveCancellation = ObserveCancellation.DEREGISTER

        /** See [CoapClientConfig.renewObservations]. Default: true. */
        public var renewObservations: Boolean = true

        /** See [CoapClientConfig.echoRetry]. Default: true. */
        public var echoRetry: Boolean = true

        /** See [CoapClientConfig.securityReserve]. Default: 64 bytes. */
        public var securityReserve: Int = DEFAULT_SECURITY_RESERVE

        /** See [CoapClientConfig.qBlock]. Default: `QBlockClientConfig()`, Q-Block off. */
        public var qBlock: QBlockClientConfig = QBlockClientConfig()

        /** See [CoapClientConfig.responseCache]. Default: null, no cache. */
        public var responseCache: ResponseCacheConfig? = null

        internal constructor(config: CoapClientConfig) : this() {
            security = config.security
            proxy = config.proxy
            requestTimeout = config.requestTimeout
            preferredBlockSize = config.preferredBlockSize
            maxResponseBodySize = config.maxResponseBodySize
            resolver = config.resolver
            observeCancellation = config.observeCancellation
            renewObservations = config.renewObservations
            echoRetry = config.echoRetry
            securityReserve = config.securityReserve
            qBlock = config.qBlock
            responseCache = config.responseCache
        }

        /**
         * The configuration with the values set so far. The builder stays usable: changing it afterwards does
         * not change configurations already built.
         *
         * @throws IllegalArgumentException when a value is out of range: a [requestTimeout] that is not
         *   positive, a [preferredBlockSize] that is not a power of two in 16..1024, a [maxResponseBodySize]
         *   below 1, a negative [securityReserve] or a [proxy] with a path or a query.
         */
        public fun build(): CoapClientConfig = CoapClientConfig(this)
    }

    public companion object {
        private const val DEFAULT_MAX_RESPONSE_BODY_SIZE: Int = 1 shl 20
        private const val DEFAULT_SECURITY_RESERVE: Int = 64

        /** Every value at its default: no message security, RFC 7959 block-wise, Q-Block and the response cache off. */
        public val Default: CoapClientConfig = Builder().build()
    }

    override fun toString(): String =
        "CoapClientConfig(security=${security != null}, proxy=$proxy, requestTimeout=$requestTimeout, " +
            "preferredBlockSize=$preferredBlockSize, qBlock=${qBlock.mode}, responseCache=$responseCache)"
}

/**
 * The [CoapClientConfig] that [block] sets up on a [CoapClientConfig.Builder]; what is not set keeps its
 * default:
 *
 * ```
 * val client = CoapClient(transport, scope, CoapClientConfig {
 *     security = OscoreClient(contexts)
 *     requestTimeout = 5.seconds
 * })
 * ```
 *
 * @throws IllegalArgumentException when a value is out of range, as [CoapClientConfig.Builder.build] does.
 */
public fun CoapClientConfig(block: CoapClientConfig.Builder.() -> Unit): CoapClientConfig =
    CoapClientConfig.Builder().apply(block).build()

/** How a [CoapClient] ends an observation whose collector went away (RFC 7641 §3.6). */
public enum class ObserveCancellation {
    /** Send a GET with Observe 1 and the same token, so the server forgets the observer at once. */
    DEREGISTER,

    /** Forget the token; the next notification is answered with a Reset, which ends it on the server. */
    FORGET,
}

/**
 * Finds the transport endpoint for a URI's host and port. The kind of [Endpoint] it returns picks the
 * endpoint's transport: an [Endpoint.Udp] or [Endpoint.Secure] its datagram transport, an [Endpoint.Tcp] or
 * [Endpoint.WebSocket] a connection. Where an [Endpoint.Udp], [Endpoint.Tcp] or [Endpoint.WebSocket] has another
 * address or port than the URI names, the request says so in Uri-Host and Uri-Port (RFC 7252 §6.4, RFC 8323 §8.5), and
 * the server sees the URI's authority.
 *
 * **Errors.** A host that cannot be resolved throws [CoapException] with [CoapException.Reason.UNRESOLVED_HOST],
 * whether the lookup failed, as a DNS lookup does without network, or this resolver knows no such host, as [Default]
 * knows no names; the message says what to do, and the underlying failure is the cause. The host is often text that a
 * user typed or a peer sent, so it is no mistake of the caller. [CoapClient] passes a [CoapException] on and reports
 * any other exception of [resolve] as [CoapException.Reason.UNRESOLVED_HOST] with it as cause, so a resolver built on
 * a platform's DNS may let that platform's exceptions through. That includes the cancellation of a lookup that times
 * out in its own `withTimeout` while the caller is still active; only the caller's own cancellation passes as one.
 *
 * A [CoapClient] does not resolve `coaps` URIs: without DTLS (RFC 7252 §9.1) it fails such a call with
 * [CoapException.Reason.TRANSPORT_UNAVAILABLE] before the resolver runs. Nor does it resolve a `coaps+tcp` or
 * `coaps+ws` URI unless a connector or listener of its endpoint runs TLS for that scheme, and it fails a call
 * whose `coaps+tcp` or `coaps+ws` URI the resolver maps to a peer not reached over TLS (an [Endpoint.Tcp] or
 * [Endpoint.WebSocket] without `usesTls`, or a datagram endpoint) the same way, before anything is sent
 * (RFC 8323 §9).
 */
public fun interface EndpointResolver {
    /**
     * The endpoint for [uri]'s host and port.
     *
     * @throws CoapException with [CoapException.Reason.UNRESOLVED_HOST] when the host cannot be resolved.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun resolve(uri: CoapUri): Endpoint

    public companion object {
        /**
         * IP literals for every scheme, in their canonical form ([IpLiteral], so that responses match by
         * endpoint equality), and `localhost` as 127.0.0.1 for datagram schemes.
         *
         * For the reliable schemes of RFC 8323 §8, responses arrive on the connection that carried the
         * request, so host names stay names, which the connector resolves and TLS checks the certificate
         * against: `coap+tcp` and `coaps+tcp` become an [Endpoint.Tcp], `coap+ws` and `coaps+ws` the
         * [Endpoint.WebSocket] at `/.well-known/coap` of the URI's authority. Datagram host names other than
         * `localhost` need a resolver that knows DNS, `DnsEndpointResolver` of kcoap-transport-ktor or one of the
         * application's own, set as [CoapClientConfig.resolver], since a response over datagrams matches its request by
         * the address it comes from. Without one, [resolve] throws [CoapException.Reason.UNRESOLVED_HOST] and says so.
         */
        public val Default: EndpointResolver = EndpointResolver { uri ->
            val usesTls = uri.scheme.security == ChannelSecurityKind.TLS
            when (uri.scheme.kind) {
                TransportKind.DATAGRAM -> {
                    val host = when {
                        uri.host == "localhost" -> "127.0.0.1"
                        else -> IpLiteral.canonical(uri.host)
                            ?: throw CoapException(
                                "Cannot resolve '${uri.host}': the default resolver takes IP literals and localhost only. Set " +
                                    "CoapClientConfig.resolver, for example to a DnsEndpointResolver of kcoap-transport-ktor",
                                CoapException.Reason.UNRESOLVED_HOST,
                            )
                    }
                    Endpoint.Udp(host, uri.port)
                }
                TransportKind.BYTE_STREAM -> Endpoint.Tcp(IpLiteral.canonical(uri.host) ?: uri.host, uri.port, usesTls)
                TransportKind.MESSAGE_STREAM -> Endpoint.WebSocket.of(IpLiteral.canonical(uri.host) ?: uri.host, uri.port, usesTls)
            }
        }
    }
}
