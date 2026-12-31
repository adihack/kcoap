package dev.kcoap.coap.server

import dev.kcoap.coap.client.EndpointResolver
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes

/**
 * How a [ForwardProxy] forwards, and how much at a time.
 *
 * Build one with the DSL, `ForwardProxyConfig { initialHopLimit = 4 }`, or with a [Builder]; [Default] has every
 * default. It is immutable, and every value is checked when it is built.
 *
 * **Limits.** A request that is being forwarded keeps its place until its answer came, at most [exchangeTimeout].
 * Beyond [maxExchangesPerClient] a client gets 4.29 Too Many Requests (RFC 8516), and beyond the other limits 5.03
 * Service Unavailable, both with a Max-Age of 5 seconds. A client with few requests is not kept out by one with many:
 * when [maxExchanges] or [maxExchangesPerOrigin] is reached, the oldest request of the client that has the most gives
 * its place up. It gets the 5.03 as well, but 5.04 Gateway Timeout if it is a POST or PATCH that went out already: the
 * server may have run it, so the client must not simply send it again. With observations it is the same
 * ([maxObservations]). Every refusal is reported as [dev.kcoap.coap.stack.EndpointEvent.LimitReached].
 *
 * Clients over UDP or DTLS count by their address, without the port, and with IPv6 by its first 64 bits, the network
 * that one party usually has to itself. Each connection counts as a client of its own, so limit connections in front of
 * the server if one party may open many.
 *
 * **Messages.** To a server the proxy is one endpoint, which has at most 65,536 Message IDs in 247 seconds (RFC 7252
 * §4.4). So that no client uses them up for all, each may cause a quarter of the messages that the
 * [upstream][ForwardProxy.upstream] endpoint sends in that time, to one server and in all, by its
 * `maxReservedMessageIdsPerPeer` and `maxReservedMessageIds`; each block of a body is one. Beyond that it gets 4.29
 * with the time to wait. Requests from addresses that nobody verified have one such quarter together, and get 5.03.
 *
 * The server's own limits hold as well: the size of a request's body, block-wise transfers and observers are those of
 * [CoapServerConfig], and the requests in progress those of the server's endpoint.
 */
public class ForwardProxyConfig private constructor(builder: Builder) {
    /**
     * Finds the address of a target. The default knows addresses only, which is enough for `ProxyTargets.network`;
     * for names take the `DnsEndpointResolver` of kcoap-transport-ktor. A name is looked up for every request, only
     * when the policy permits it, and the policy is asked about the address as well.
     */
    public val resolver: EndpointResolver = builder.resolver

    /** How long the server may take to answer one message, a block of a body included, before the client gets 5.04. */
    public val requestTimeout: Duration = builder.requestTimeout

    /**
     * How long a request may take until the whole answer is there, with every block of both bodies, before the client
     * gets 5.04. Less than EXCHANGE_LIFETIME (247 seconds, RFC 7252 §4.8.2), or a client may give up before that.
     */
    public val exchangeTimeout: Duration = builder.exchangeTimeout

    /**
     * What this proxy calls itself in the diagnostic payload of a 5.08 Hop Limit Reached (RFC 8768 §4), by which
     * operators find a loop: visible characters without spaces, at most 40. Clients see it, so do not take the name
     * of the host. Null, the default, makes a random one for each server.
     */
    public val name: String? = builder.name

    /** The Hop-Limit of a request that comes without one, 1..255 (RFC 8768 §3): how many proxies it may still pass. */
    public val initialHopLimit: Int = builder.initialHopLimit

    /**
     * Whether a client over UDP must show that it receives at its address before the proxy forwards for it: its first
     * request gets a 4.01 with an Echo option, which it repeats (RFC 9175 §2.3). Otherwise anybody can use the proxy
     * with somebody else's address. Not asked for are clients on a connection or with DTLS, whose address is known,
     * and requests with an OSCORE option: their client must not act on an unprotected 4.01, so
     * [maxUnverifiedExchanges] and [maxUnverifiedObservations] hold for them.
     *
     * A Non-confirmable request that wants no response (RFC 7967) gets the 4.01 too, and a kcoap client then sends it
     * again. If the question itself is lost, so is that request, and nobody hears of it.
     *
     * Switch it off only where nobody can send with a forged address, for clients that do not repeat a request with
     * Echo.
     */
    public val verifiesClientAddresses: Boolean = builder.verifiesClientAddresses

    /**
     * The largest response body the proxy puts together from blocks. A larger one is a 5.02. The proxy fetches the
     * whole body before the client gets the first block, so one small request may cost the network behind it this
     * much, also when the client wants no more. Where that network is slow, set it to what the devices there really
     * have.
     */
    public val maxResponseBodySize: Int = builder.maxResponseBodySize

    /** The most requests being forwarded at a time. Keep it below the server endpoint's `maxConcurrentRequests`. */
    public val maxExchanges: Int = builder.maxExchanges

    /** The most of them for one client. */
    public val maxExchangesPerClient: Int = builder.maxExchangesPerClient

    /** The most of them to one server. One that does not answer holds each for up to [requestTimeout]. */
    public val maxExchangesPerOrigin: Int = builder.maxExchangesPerOrigin

    /**
     * The most of them for clients whose address nobody verified: those that send OSCORE messages over UDP without
     * DTLS, and every client over UDP without [verifiesClientAddresses]. They can come from forged addresses, so when
     * places are short they give way to the others.
     */
    public val maxUnverifiedExchanges: Int = builder.maxUnverifiedExchanges

    /**
     * The most observations the proxy has with servers (RFC 7641 §5). Clients that observe the same thing share one,
     * but under OSCORE each has its own. The proxy keeps the last notification of each, up to 64 KiB.
     *
     * For one more, at this limit or the next two, one ends whose server has said nothing for a day, or else the oldest
     * one of the client that has the most, if that has more than the newcomer: its client gets a 5.03 for the last
     * notification. Where there is no such one, the newcomer is answered without Observe (§4.1), and so is a client
     * whose notification is larger. Under OSCORE a request says inside that it observes, where the proxy cannot
     * change it, so there a newcomer without a place gets 5.03 and is not forwarded.
     */
    public val maxObservations: Int = builder.maxObservations

    /** The most of them with one server. It sees a single client, the proxy, which it may allow only a few. */
    public val maxObservationsPerOrigin: Int = builder.maxObservationsPerOrigin

    /**
     * The most of them for clients whose address nobody verified, which are those of [maxUnverifiedExchanges]. When
     * places are short they give way to the others, and never take the place of one.
     */
    public val maxUnverifiedObservations: Int = builder.maxUnverifiedObservations

    init {
        require(requestTimeout.isPositive()) { "Request timeout must be positive: $requestTimeout" }
        require(exchangeTimeout.isPositive()) { "Exchange timeout must be positive: $exchangeTimeout" }
        require(name == null || (name.length in 1..MAX_NAME_LENGTH && name.all { it in '!'..'~' })) {
            "A proxy's name has 1 to $MAX_NAME_LENGTH visible ASCII characters and no space: $name"
        }
        require(initialHopLimit in 1..255) { "Hop-Limit is in 1..255 (RFC 8768 §3): $initialHopLimit" }
        require(maxResponseBodySize > 0) { "Maximum response body size must be positive: $maxResponseBodySize" }
        require(maxExchanges > 0) { "At least one request must be allowed: $maxExchanges" }
        require(maxExchangesPerClient > 0) { "At least one request per client must be allowed: $maxExchangesPerClient" }
        require(maxExchangesPerOrigin > 0) { "At least one request per server must be allowed: $maxExchangesPerOrigin" }
        require(maxUnverifiedExchanges >= 0) { "The unverified requests must not be negative: $maxUnverifiedExchanges" }
        require(maxObservations >= 0) { "The observations must not be negative: $maxObservations" }
        require(maxObservationsPerOrigin >= 0) { "The observations must not be negative: $maxObservationsPerOrigin" }
        require(maxUnverifiedObservations >= 0) {
            "The unverified observations must not be negative: $maxUnverifiedObservations"
        }
    }

    /** A [Builder] holding this configuration's values, to build a changed copy. */
    public fun toBuilder(): Builder = Builder(this)

    /**
     * Collects the values of a [ForwardProxyConfig]; every property starts at its default, documented on the property
     * of the same name. Not thread safe: build on one thread, then share the configuration.
     */
    public class Builder public constructor() {
        /** See [ForwardProxyConfig.resolver]. Default: [EndpointResolver.Default], which knows addresses only. */
        public var resolver: EndpointResolver = EndpointResolver.Default

        /** See [ForwardProxyConfig.requestTimeout]. Default: 2 minutes, above MAX_TRANSMIT_WAIT (RFC 7252 §4.8.2). */
        public var requestTimeout: Duration = 2.minutes

        /** See [ForwardProxyConfig.exchangeTimeout]. Default: 4 minutes. */
        public var exchangeTimeout: Duration = 4.minutes

        /** See [ForwardProxyConfig.name]. Default: null, a random one. */
        public var name: String? = null

        /** See [ForwardProxyConfig.initialHopLimit]. Default: 16, as RFC 8768 §3 asks. */
        public var initialHopLimit: Int = DEFAULT_HOP_LIMIT

        /** See [ForwardProxyConfig.verifiesClientAddresses]. Default: true. */
        public var verifiesClientAddresses: Boolean = true

        /** See [ForwardProxyConfig.maxResponseBodySize]. Default: 256 KiB. */
        public var maxResponseBodySize: Int = 1 shl 18

        /** See [ForwardProxyConfig.maxExchanges]. Default: 128. */
        public var maxExchanges: Int = 128

        /** See [ForwardProxyConfig.maxExchangesPerClient]. Default: 16. */
        public var maxExchangesPerClient: Int = 16

        /** See [ForwardProxyConfig.maxExchangesPerOrigin]. Default: 8. */
        public var maxExchangesPerOrigin: Int = 8

        /** See [ForwardProxyConfig.maxUnverifiedExchanges]. Default: 32. */
        public var maxUnverifiedExchanges: Int = 32

        /** See [ForwardProxyConfig.maxObservations]. Default: 512. */
        public var maxObservations: Int = 512

        /** See [ForwardProxyConfig.maxObservationsPerOrigin]. Default: 128. */
        public var maxObservationsPerOrigin: Int = 128

        /** See [ForwardProxyConfig.maxUnverifiedObservations]. Default: 128. */
        public var maxUnverifiedObservations: Int = 128

        internal constructor(config: ForwardProxyConfig) : this() {
            resolver = config.resolver
            requestTimeout = config.requestTimeout
            exchangeTimeout = config.exchangeTimeout
            name = config.name
            initialHopLimit = config.initialHopLimit
            verifiesClientAddresses = config.verifiesClientAddresses
            maxResponseBodySize = config.maxResponseBodySize
            maxExchanges = config.maxExchanges
            maxExchangesPerClient = config.maxExchangesPerClient
            maxExchangesPerOrigin = config.maxExchangesPerOrigin
            maxUnverifiedExchanges = config.maxUnverifiedExchanges
            maxObservations = config.maxObservations
            maxObservationsPerOrigin = config.maxObservationsPerOrigin
            maxUnverifiedObservations = config.maxUnverifiedObservations
        }

        /**
         * The configuration with the values set so far.
         *
         * @throws IllegalArgumentException when a value is out of range.
         */
        public fun build(): ForwardProxyConfig = ForwardProxyConfig(this)
    }

    public companion object {
        private const val DEFAULT_HOP_LIMIT = 16
        private const val MAX_NAME_LENGTH = 40

        /** Every value at its default. */
        public val Default: ForwardProxyConfig = Builder().build()
    }

    override fun toString(): String =
        "ForwardProxyConfig(maxExchanges=$maxExchanges, maxExchangesPerClient=$maxExchangesPerClient, " +
            "maxExchangesPerOrigin=$maxExchangesPerOrigin, maxUnverifiedExchanges=$maxUnverifiedExchanges, " +
            "maxObservations=$maxObservations, maxObservationsPerOrigin=$maxObservationsPerOrigin, " +
            "maxUnverifiedObservations=$maxUnverifiedObservations, " +
            "verifiesClientAddresses=$verifiesClientAddresses, initialHopLimit=$initialHopLimit)"
}

/**
 * The [ForwardProxyConfig] that [block] sets up; what is not set keeps its default.
 *
 * @throws IllegalArgumentException when a value is out of range.
 */
public fun ForwardProxyConfig(block: ForwardProxyConfig.Builder.() -> Unit): ForwardProxyConfig =
    ForwardProxyConfig.Builder().apply(block).build()
