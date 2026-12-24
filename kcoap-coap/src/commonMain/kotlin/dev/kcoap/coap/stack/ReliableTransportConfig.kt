package dev.kcoap.coap.stack

import dev.kcoap.coap.SignalingOptions
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * How a [CoapEndpoint] runs CoAP over reliable transports (RFC 8323): what its Capabilities and Settings
 * Message announces, and how it manages connections, which RFC 8323 §3 leaves to the implementation.
 *
 * @property maxMessageSize the largest message this endpoint receives, announced as Max-Message-Size in
 *   its CSM (§5.3.1) and enforced: a larger message aborts the connection (§5.6). Above 1152, together
 *   with [blockWiseTransfer], it also announces BERT (§5.3.2). The default follows the §5.3.2
 *   implementation note: 8 KiB BERT blocks plus 512 bytes for header and options.
 * @property blockWiseTransfer whether the CSM carries Block-Wise-Transfer (§5.3.2). The stack implements
 *   RFC 7959 and BERT, so it is on by default.
 * @property csmTimeout how long to wait for the peer's CSM, which MUST be its first message; without one
 *   the connection is aborted (§3.3). A client sends its first request once the CSM is there, so block
 *   sizes follow the peer's Max-Message-Size from the start.
 * @property connectTimeout how long opening a connection may take, transport and TLS or WebSocket
 *   handshakes included.
 * @property idleTimeout how long a connection this endpoint opened stays open without exchanges, pending
 *   requests or traffic before the endpoint releases it (§5.5), the dynamic connection management of §3;
 *   null keeps it open. Accepted connections are left to the peer that opened them while it is there
 *   ([acceptedIdleTimeout]).
 * @property releaseTimeout after sending a Release, how long to wait for the peer to close before
 *   closing anyway; after receiving one, how long to wait for pending requests to be answered and own
 *   requests to be answered before closing (§5.5).
 * @property pingTimeout how long a Ping waits for its Pong, which §5.4 leaves to the application; it
 *   bounds [CoapEndpoint.ping] and keep-alive pings. A keep-alive Ping has this long once it is on its way, not while
 *   it waits behind other messages. No transport says how much of those is still in its buffers or the system's, so
 *   the endpoint estimates it: 4 MiB at most, of which the peer takes 1 MiB within [writeStallTimeout] (a minute when
 *   that is null or infinite), 17 KB/s by default. A Ping right after 1 MiB of notifications gets a minute more, and one
 *   on a connection that sent little gets nothing. A peer that is always slower than that may be dropped although it
 *   reads; give such links a longer [writeStallTimeout].
 * @property keepAliveInterval send a Ping after this long without receiving anything, and abort the
 *   connection when nothing arrives within [pingTimeout] after it (§3.4, §4.4). Null disables it.
 * @property maxPendingConnections the most accepted connections whose peer has not sent its CSM yet
 *   (§3.3), each held for at most [csmTimeout]. A connection beyond it is closed at once and reported as
 *   [EndpointEvent.LimitReached], so peers that connect and never speak cannot exhaust memory, as RFC 7252
 *   §11.3 asks of any state an unauthenticated peer can create. Established connections do not count.
 * @property maxConnections the most connections the endpoint keeps at once, those it opened and those it
 *   accepted. Each holds a reader, a writer, timers and buffers, and every source port is a peer of its own,
 *   so an accepted connection beyond it is closed at once and reported as [EndpointEvent.LimitReached],
 *   however it got past [maxPendingConnections]. Connections this endpoint opens are not refused. A connection
 *   counts until its transport is closed, also while its peer still has to take what is queued for it.
 * @property writeStallTimeout how long the peer may take none of what is queued for it before the connection is
 *   dropped, so that a peer that does not read holds neither memory nor request handlers for long. It limits the time
 *   without progress, not the time a message takes: each 16 KiB of a message has the whole timeout, so a large message
 *   on a slow link goes through. ktor's sockets on the JVM and Android, though, show progress in steps of about 1 MiB
 *   once their own buffer is full, so there a peer that takes less than 1 MiB in this time, 17 KB/s by default, may be
 *   dropped although it reads. A WebSocket takes a message whole and shows no progress within it, so there a peer may
 *   take nothing for as many timeouts as the largest of the last messages has pieces of 16 KiB: 65 of them for 1 MiB.
 *   Null waits for as long as the transport does, and so do Pings that are queued behind what the peer does not take.
 * @property acceptedIdleTimeout after how long without a message from its peer an accepted connection is tested with a
 *   Ping (§5.4); when nothing arrives within [pingTimeout] after it, the connection is aborted. A client that vanished
 *   without closing, as phones that lose their network do, so frees its place among [maxConnections], while one that is
 *   only quiet, such as an observer, answers and stays. RFC 8323 §3.4 and §5.4 let either side test a connection at any
 *   time. The Ping wakes the radio of a sleeping peer, so the default is long; null never tests. A shorter
 *   [keepAliveInterval] takes its place.
 */
public class ReliableTransportConfig(
    public val maxMessageSize: Long = DEFAULT_MAX_MESSAGE_SIZE,
    public val blockWiseTransfer: Boolean = true,
    public val csmTimeout: Duration = 10.seconds,
    public val connectTimeout: Duration = 30.seconds,
    public val idleTimeout: Duration? = 30.seconds,
    public val releaseTimeout: Duration = 5.seconds,
    public val pingTimeout: Duration = 30.seconds,
    public val keepAliveInterval: Duration? = null,
    public val maxPendingConnections: Int = DEFAULT_MAX_PENDING_CONNECTIONS,
    public val maxConnections: Int = DEFAULT_MAX_CONNECTIONS,
    public val writeStallTimeout: Duration? = DEFAULT_WRITE_STALL_TIMEOUT,
    public val acceptedIdleTimeout: Duration? = DEFAULT_ACCEPTED_IDLE_TIMEOUT,
) {
    /** The constructor of 0.1.0, for code compiled against it. */
    @Deprecated("Kept for binary compatibility", level = DeprecationLevel.HIDDEN)
    public constructor(
        maxMessageSize: Long = DEFAULT_MAX_MESSAGE_SIZE,
        blockWiseTransfer: Boolean = true,
        csmTimeout: Duration = 10.seconds,
        connectTimeout: Duration = 30.seconds,
        idleTimeout: Duration? = 30.seconds,
        releaseTimeout: Duration = 5.seconds,
        pingTimeout: Duration = 30.seconds,
        keepAliveInterval: Duration? = null,
        maxPendingConnections: Int = DEFAULT_MAX_PENDING_CONNECTIONS,
        maxConnections: Int = DEFAULT_MAX_CONNECTIONS,
    ) : this(
        maxMessageSize, blockWiseTransfer, csmTimeout, connectTimeout, idleTimeout, releaseTimeout, pingTimeout,
        keepAliveInterval, maxPendingConnections, maxConnections, DEFAULT_WRITE_STALL_TIMEOUT, DEFAULT_ACCEPTED_IDLE_TIMEOUT,
    )

    init {
        require(maxMessageSize in MIN_MAX_MESSAGE_SIZE..MAX_MAX_MESSAGE_SIZE) {
            "Max-Message-Size must be in $MIN_MAX_MESSAGE_SIZE..$MAX_MAX_MESSAGE_SIZE: $maxMessageSize"
        }
        require(csmTimeout.isPositive()) { "CSM timeout must be positive: $csmTimeout" }
        require(connectTimeout.isPositive()) { "Connect timeout must be positive: $connectTimeout" }
        require(idleTimeout == null || idleTimeout.isPositive()) { "Idle timeout must be positive: $idleTimeout" }
        require(!releaseTimeout.isNegative()) { "Release timeout must not be negative: $releaseTimeout" }
        require(pingTimeout.isPositive()) { "Ping timeout must be positive: $pingTimeout" }
        require(keepAliveInterval == null || keepAliveInterval.isPositive()) { "Keep-alive interval must be positive" }
        require(maxPendingConnections > 0) { "At least one pending connection must be allowed: $maxPendingConnections" }
        require(maxConnections > 0) { "At least one connection must be allowed: $maxConnections" }
        require(writeStallTimeout == null || writeStallTimeout.isPositive()) { "Write-stall timeout must be positive: $writeStallTimeout" }
        require(acceptedIdleTimeout == null || acceptedIdleTimeout.isPositive()) {
            "Idle timeout of accepted connections must be positive: $acceptedIdleTimeout"
        }
    }

    /** Whether the CSM announces BERT: Block-Wise-Transfer with a Max-Message-Size above 1152 (§5.3.2). */
    public val announcesBert: Boolean get() = blockWiseTransfer && maxMessageSize > SignalingOptions.BASE_MAX_MESSAGE_SIZE

    override fun toString(): String =
        "ReliableTransportConfig(maxMessageSize=$maxMessageSize, blockWiseTransfer=$blockWiseTransfer, " +
            "idleTimeout=$idleTimeout, keepAliveInterval=$keepAliveInterval, writeStallTimeout=$writeStallTimeout, " +
            "acceptedIdleTimeout=$acceptedIdleTimeout)"

    public companion object {
        /** 8 KiB BERT blocks with 512 bytes for header and options (RFC 8323 §5.3.2 implementation note). */
        public const val DEFAULT_MAX_MESSAGE_SIZE: Long = 8192 + 512

        /** Enough for a header, a token, a few options and a 16-byte block. */
        public const val MIN_MAX_MESSAGE_SIZE: Long = 64

        /** Max-Message-Size is a uint of at most 4 bytes (§5.3.1); kcoap keeps messages within an array. */
        public const val MAX_MAX_MESSAGE_SIZE: Long = Int.MAX_VALUE.toLong()

        /** See [maxPendingConnections]. */
        public const val DEFAULT_MAX_PENDING_CONNECTIONS: Int = 128

        /** See [maxConnections]. */
        public const val DEFAULT_MAX_CONNECTIONS: Int = 1024

        /** One minute, as web servers commonly wait between two writes; see [writeStallTimeout]. */
        public val DEFAULT_WRITE_STALL_TIMEOUT: Duration = 1.minutes

        /** Ten minutes; see [acceptedIdleTimeout]. */
        public val DEFAULT_ACCEPTED_IDLE_TIMEOUT: Duration = 10.minutes
    }
}
