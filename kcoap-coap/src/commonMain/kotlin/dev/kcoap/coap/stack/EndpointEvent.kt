package dev.kcoap.coap.stack

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.SecurityIdentity
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.SessionEndReason
import kotlin.time.Duration

/**
 * Something that happened on a [CoapEndpoint], for metrics and diagnostics. Messages themselves are
 * seen through a [MessageInterceptor]; events cover what has no message of its own.
 *
 * A `reason` or `limit` is an enum, a bounded set fit for counting. A `detail` or `diagnostic` is text for a log: it
 * may change with any release and can hold what the peer sent, so it is no label of a metric.
 *
 * New subtypes may be added in any minor release, so a `when` over events should have an `else` branch. Only kcoap creates
 * events, so that they can gain properties; to test a listener, let a client talk to a server in memory
 * (kcoap-testkit).
 */
public sealed interface EndpointEvent {
    /** The peer the event concerns. */
    public val peer: Endpoint

    /** A Confirmable message was sent again (RFC 7252 §4.2); [attempt] counts from 1. */
    public class Retransmitted internal constructor(
        override val peer: Endpoint,
        public val messageId: Int,
        public val attempt: Int,
    ) : EndpointEvent {
        override fun toString(): String = "Retransmitted(peer=$peer, mid=$messageId, attempt=$attempt)"
    }

    /** A Confirmable message was not acknowledged after MAX_RETRANSMIT retransmissions. */
    public class TransmissionTimedOut internal constructor(
        override val peer: Endpoint,
        public val messageId: Int,
    ) : EndpointEvent {
        override fun toString(): String = "TransmissionTimedOut(peer=$peer, mid=$messageId)"
    }

    /** The peer answered one of our messages with a Reset. */
    public class ResetReceived internal constructor(
        override val peer: Endpoint,
        public val messageId: Int,
    ) : EndpointEvent {
        override fun toString(): String = "ResetReceived(peer=$peer, mid=$messageId)"
    }

    /** A message arrived again within its deduplication lifetime (RFC 7252 §4.5). */
    public class DuplicateReceived internal constructor(
        override val peer: Endpoint,
        public val messageId: Int,
    ) : EndpointEvent {
        override fun toString(): String = "DuplicateReceived(peer=$peer, mid=$messageId)"
    }

    /**
     * What [peer] sent was not a well-formed message. A datagram was answered with a Reset if its header showed a
     * Confirmable message, and dropped otherwise (RFC 7252 §4.2, §4.3); a connection was aborted (RFC 8323 §5.6).
     * [reason] is a bounded set fit for counting; [detail] is what the parser said, for a log.
     */
    public class MalformedMessage internal constructor(
        override val peer: Endpoint,
        public val reason: Reason,
        public val detail: String? = null,
    ) : EndpointEvent {
        /** Why a message was malformed. New reasons may be added in any minor release; use an `else` branch. */
        public enum class Reason {
            /** A datagram with a CoAP version other than 1, silently ignored (RFC 7252 §3). */
            UNKNOWN_VERSION,

            /**
             * A message format error (RFC 7252 §3, §3.1, §4.2; RFC 8323 §3.2, §4.2): a header, token, option or
             * payload marker that breaks the encoding, or on a connection a message above the Max-Message-Size this
             * side announced (RFC 8323 §5.3.1).
             */
            FORMAT_ERROR,
        }

        override fun toString(): String =
            "MalformedMessage(peer=$peer, reason=$reason" + (detail?.let { ", detail=$it" } ?: "") + ")"
    }

    /**
     * A well-formed message from [peer] was rejected with a Reset, dropped or ignored, because it broke a rule of
     * the messaging layer or this endpoint lacked the context to process it; or a datagram was dropped unparsed
     * because no answer could reach its source ([Reason.INVALID_SOURCE]). On reliable transports, which have no
     * Message IDs, [messageId] is 0. [reason] is a bounded set fit for counting; [detail], when there is one, adds
     * what a log needs, such as the numbers of unrecognized options.
     */
    public class MessageRejected internal constructor(
        override val peer: Endpoint,
        public val messageId: Int,
        public val reason: Reason,
        public val detail: String? = null,
    ) : EndpointEvent {
        /** Why a message was rejected. New reasons may be added in any minor release; use an `else` branch. */
        public enum class Reason {
            /** An Empty Confirmable message, a CoAP ping, answered with a Reset as RFC 7252 §4.3 asks. */
            PING,

            /**
             * An Empty Non-confirmable message, dropped: a Non-confirmable message carries a request or a response
             * (RFC 7252 §4.3).
             */
            EMPTY_NON_CONFIRMABLE,

            /**
             * A code of a reserved class (1, 6 or 7 over datagrams, RFC 7252 §4.2, §4.3), rejected with a Reset if
             * Confirmable and dropped otherwise; on a connection a code that is neither a request, a response nor
             * signaling, dropped.
             */
            RESERVED_CODE,

            /** A signaling code (7.xx) that RFC 8323 §5 does not assign, dropped. */
            UNKNOWN_SIGNAL,

            /** A request to an endpoint without a server, rejected with a Reset (RFC 7252 §4.2). */
            NO_SERVER,

            /**
             * A response whose token matches no exchange, rejected with a Reset (RFC 7252 §5.3.2), which also cancels
             * an observation the client no longer has (RFC 7641 §3.6); dropped on a connection.
             */
            UNKNOWN_TOKEN,

            /**
             * A Non-confirmable request, or a response, with a critical option this endpoint does not recognize, or
             * one that counts as such for its length or repetition (RFC 7252 §5.4.1, §5.4.3, §5.4.5): rejected with a
             * Reset, or dropped on a connection. A Confirmable request gets 4.02 Bad Option instead.
             */
            UNRECOGNIZED_CRITICAL_OPTION,

            /**
             * An Acknowledgement carrying a request or a code of a reserved class, silently ignored (RFC 7252
             * §4.2).
             */
            INVALID_ACKNOWLEDGEMENT,

            /**
             * A response piggybacked on the Acknowledgement of a request, whose token is not the request's
             * (RFC 7252 §5.3.2): ignored, so the request stays outstanding.
             */
            FOREIGN_TOKEN,

            /** A Reset that is not Empty, silently ignored (RFC 7252 §4.2). */
            INVALID_RESET,

            /**
             * A datagram from UDP source port 0, which names no port to answer to (RFC 768), dropped before it was
             * parsed: a Reset to a ping or to a format error (RFC 7252 §4.2, §4.3), an ACK or a response would all
             * fail to send. [messageId] is the one in its header, or 0 for a datagram shorter than a header.
             */
            INVALID_SOURCE,
        }

        override fun toString(): String =
            "MessageRejected(peer=$peer, mid=$messageId, reason=$reason" + (detail?.let { ", detail=$it" } ?: "") + ")"
    }

    /**
     * A response from [peer] to a request message security protected, which the client did not act on because it
     * was not verified. Nothing else shows it to an observation, whose collectors a failure would end, which
     * RFC 8613 §8.4.2 forbids for one bad notification. [reason] is a bounded set fit for counting; [detail] is what
     * the security layer said, for a log.
     */
    public class ResponseRejected internal constructor(
        override val peer: Endpoint,
        public val reason: Reason,
        public val detail: String? = null,
    ) : EndpointEvent {
        /** Why a response was rejected. New reasons may be added in any minor release; use an `else` branch. */
        public enum class Reason {
            /**
             * It failed verification and was dropped (RFC 8613 §8.4): a protected response that did not verify, a
             * replay, an unprotected response that is not an error, or one that came before the request was protected.
             * One that the security layer failed on with another exception, which is a fault on this side and logged
             * at ERROR, counts as unverified too. Its exchange goes on: a request waits for a response that verifies,
             * and fails with [CoapException.Reason.RESPONSE_TIMEOUT] when none comes, with the last such failure as
             * cause and their count in its message; an observation keeps its collectors.
             */
            VERIFICATION_FAILED,

            /**
             * An error that came without message security (RFC 8613 §8.2), which nothing acts on (ADR 0008): a
             * request that has no verified response yet fails with [CoapException.Reason.UNVERIFIED_RESPONSE], which
             * carries it, and an established observation drops it.
             */
            UNVERIFIED,
        }

        override fun toString(): String =
            "ResponseRejected(peer=$peer, reason=$reason" + (detail?.let { ", detail=$it" } ?: "") + ")"
    }

    /**
     * The DTLS session to [peer] ended for [reason], or its link, where the transport says so
     * ([dev.kcoap.transport.DatagramEvent.SessionEnded]); its exchanges and observations were failed (RFC 7252 §9.1.1).
     */
    public class SessionEnded internal constructor(
        override val peer: Endpoint,
        public val reason: SessionEndReason,
    ) : EndpointEvent {
        override fun toString(): String = "SessionEnded(peer=$peer, reason=$reason)"
    }

    /**
     * A connection to [peer] was opened ([isInitiator]) or accepted (RFC 8323); the CSM exchange follows.
     */
    public class ConnectionOpened internal constructor(
        override val peer: Endpoint,
        public val isInitiator: Boolean,
    ) : EndpointEvent {
        override fun toString(): String = "ConnectionOpened(peer=$peer, initiator=$isInitiator)"
    }

    /**
     * The peer sent a CSM (RFC 8323 §5.3). The values are the settings in force after it, since CSM options
     * are cumulative: its Max-Message-Size, and whether it announced Block-Wise-Transfer.
     */
    public class CsmReceived internal constructor(
        override val peer: Endpoint,
        public val maxMessageSize: Long,
        public val blockWiseTransfer: Boolean,
    ) : EndpointEvent {
        override fun toString(): String = "CsmReceived(peer=$peer, maxMessageSize=$maxMessageSize, blockWiseTransfer=$blockWiseTransfer)"
    }

    /**
     * The peer sent a Release (RFC 8323 §5.5): the connection takes no new requests and closes once the
     * requests in progress are answered. Clients do not reconnect to [peer] for [holdOff]. The
     * [alternativeAddresses] are reported, not followed: a connection there would not inherit the security
     * properties of this one (§10.1), so following them is the application's decision.
     */
    public class ReleaseReceived internal constructor(
        override val peer: Endpoint,
        public val alternativeAddresses: List<String>,
        public val holdOff: Duration?,
        public val diagnostic: String?,
    ) : EndpointEvent {
        override fun toString(): String =
            "ReleaseReceived(peer=$peer, alternativeAddresses=$alternativeAddresses, holdOff=$holdOff, diagnostic=$diagnostic)"
    }

    /** The peer aborted the connection (RFC 8323 §5.6). */
    public class AbortReceived internal constructor(
        override val peer: Endpoint,
        public val badCsmOption: Int?,
        public val diagnostic: String?,
    ) : EndpointEvent {
        override fun toString(): String = "AbortReceived(peer=$peer, badCsmOption=$badCsmOption, diagnostic=$diagnostic)"
    }

    /**
     * This endpoint aborted the connection (RFC 8323 §5.6), for example after a missing CSM, a message
     * format error, a message above its Max-Message-Size or an unknown critical signaling option.
     */
    public class AbortSent internal constructor(
        override val peer: Endpoint,
        public val badCsmOption: Int?,
        public val diagnostic: String,
    ) : EndpointEvent {
        override fun toString(): String = "AbortSent(peer=$peer, badCsmOption=$badCsmOption, diagnostic=$diagnostic)"
    }

    /**
     * The connection to [peer] closed. Its exchanges failed with [CoapException.Reason.CONNECTION_CLOSED]
     * and its observations ended (RFC 8323 §3.4, §7.4). [detail] says why, for a log.
     */
    public class ConnectionClosed internal constructor(
        override val peer: Endpoint,
        public val detail: String,
    ) : EndpointEvent {
        override fun toString(): String = "ConnectionClosed(peer=$peer, detail=$detail)"
    }

    /**
     * A resource bound was reached, so the endpoint dropped or refused something [peer] sent or asked for
     * instead of keeping more state (RFC 7252 §11.3). [limit] says which bound and so what happened; the
     * configuration property it names documents both.
     */
    public class LimitReached internal constructor(
        override val peer: Endpoint,
        public val limit: Limit,
    ) : EndpointEvent {
        /** The bounds an endpoint keeps. New ones may be added in any minor release; use an `else` branch. */
        public enum class Limit {
            /**
             * [CoapEndpointConfig.maxDeduplicationEntries]: a new message from [peer] was dropped, because every
             * message remembered must still be processed at most once (RFC 7252 §4.5), or because it was a
             * non-idempotent request, which would have had to be remembered too, while three quarters of the bound
             * hold such messages.
             */
            DEDUPLICATION_ENTRIES,

            /**
             * [CoapEndpointConfig.maxDeduplicationEntriesPerPeer]: a new message from [peer] was dropped, because
             * every message remembered from [peer] must still be processed at most once (RFC 7252 §4.5).
             */
            DEDUPLICATION_ENTRIES_PER_PEER,

            /** [CoapEndpointConfig.maxConcurrentRequests]: a request was answered with 5.03, or dropped. */
            CONCURRENT_REQUESTS,

            /**
             * [CoapEndpointConfig.maxConcurrentRequestsPerConnection]: a request on the connection to [peer] was
             * answered with 5.03.
             */
            CONCURRENT_REQUESTS_PER_CONNECTION,

            /**
             * [CoapEndpointConfig.maxExchangesPerPeer]: a request failed, or a separate response or
             * notification was not sent.
             */
            EXCHANGES_PER_PEER,

            /**
             * [CoapEndpointConfig.maxExchanges]: a request to [peer] failed, a separate response to [peer] was not
             * sent, or a notification to [peer] was not sent yet (it goes later, with the latest state); or a
             * Confirmable message to [peer] that a retransmission had not got acknowledged either was given up
             * early, to make room for a new one.
             */
            EXCHANGES,

            /**
             * [CoapEndpointConfig.maxReservedMessageIds]: a message to [peer] that needed a new Message ID, a
             * request, a separate response or a notification, was not sent (RFC 7252 §4.4), a notification not
             * yet (it goes later, with the latest state). A response to a Non-confirmable request is refused
             * already at three quarters of the bound.
             */
            MESSAGE_IDS,

            /**
             * [CoapEndpointConfig.maxReservedMessageIdsPerPeer]: a message to [peer] that needed a new Message
             * ID was not sent (RFC 7252 §4.4), as for `MESSAGE_IDS`.
             */
            MESSAGE_IDS_PER_PEER,

            /** `CoapServerConfig.maxObservers`: a registration was served without Observe. */
            OBSERVERS,

            /** `CoapServerConfig.maxObserversPerResource`: a registration was served without Observe. */
            OBSERVERS_PER_RESOURCE,

            /** `CoapServerConfig.maxObserversPerPeer`: a registration was served without Observe. */
            OBSERVERS_PER_PEER,

            /** [ReliableTransportConfig.maxPendingConnections]: an accepted connection was closed. */
            PENDING_CONNECTIONS,

            /** [ReliableTransportConfig.maxConnections]: an accepted connection was closed. */
            CONNECTIONS,

            /**
             * The connection to [peer] was aborted, because more than 1024 of its Pings waited for their Pong
             * (RFC 8323 §5.4): it does not read the Pongs, or its Pings ask for Custody of a request that is not
             * answered yet.
             */
            PENDING_PONGS,

            /**
             * The connection to [peer] was aborted, because it left more than 2048 refusals of its requests unread:
             * 5.03 of an endpoint at its limits, or 5.01 of one without a server.
             */
            PENDING_REFUSALS,

            /**
             * `CoapServerConfig.amplificationFactor`: a response to an address not yet verified was held back,
             * and a 4.01 Unauthorized with Echo went to that address instead (RFC 9175 §2.4 item 3). So does one in
             * place of the first request that a `ForwardProxy` is to forward for an address.
             */
            AMPLIFICATION_FACTOR,

            /**
             * `CoapServerConfig.maxVerifiedAddresses`: [peer], the address verified longest ago, was forgotten
             * to make room for a newly verified one; it is challenged again when it next needs to be verified.
             */
            VERIFIED_ADDRESSES,

            /**
             * `CoapServerConfig.maxVerifiedAddresses`: the oldest outstanding Echo challenge, the one sent to
             * [peer], was dropped for a new one; that Echo value no longer verifies the address.
             */
            ADDRESS_CHALLENGES,

            /**
             * `CoapServerConfig.maxConcurrentTransfers`: the response held back longest, that of a POST or
             * PATCH from [peer] kept for its repeat with Echo, was dropped for a new one (RFC 9175 §2.4
             * item 3). When that repeat comes, the request runs again.
             */
            HELD_BACK_RESPONSES,

            /**
             * `QBlockServerConfig.maxPartialBodies`: a Q-Block1 upload from [peer] that would start one more
             * partial body was refused with 5.03 Service Unavailable and Max-Age (RFC 9177 §4.3, RFC 7959 §7.1).
             */
            PARTIAL_BODIES,

            /**
             * `QBlockServerConfig.maxBodiesPerPeer`: a new Q-Block1 upload from [peer] was refused with 5.03 and
             * Max-Age, or the oldest Q-Block2 body kept for [peer] was dropped for a new one.
             */
            BODIES_PER_PEER,

            /**
             * `QBlockServerConfig.maxCachedBodies`: the Q-Block2 body, or the record of a completed Q-Block1
             * body, used longest ago, that of [peer], was dropped for a new one. A later request for its missing
             * blocks runs a GET or FETCH again and gets 4.08 for other methods (RFC 9177 §4.4).
             */
            CACHED_BODIES,

            /**
             * `CoapServerConfig.maxConcurrentTransfers`: a Block1 upload from [peer], whose next block gets 4.08, or
             * the representation kept for the later Block2 blocks of a response to [peer], for which the handler of a GET
             * or FETCH then runs again, was dropped for a new one (RFC 7959 §2.4, §2.5).
             */
            BLOCKWISE_TRANSFERS,

            /**
             * `ForwardProxyConfig.maxExchanges` or `maxUnverifiedExchanges`: a request of [peer] was not forwarded,
             * or gave its place to one of a client with fewer, and was answered with 5.03 and Max-Age, or with 5.04
             * when its server may have run it already.
             */
            PROXIED_EXCHANGES,

            /**
             * `ForwardProxyConfig.maxExchangesPerClient`: a request of [peer] was answered with 4.29 and Max-Age (RFC
             * 8516).
             */
            PROXIED_EXCHANGES_PER_CLIENT,

            /** `ForwardProxyConfig.maxExchangesPerOrigin`: a request of [peer] was answered with 5.03 and Max-Age. */
            PROXIED_EXCHANGES_PER_ORIGIN,

            /**
             * `ForwardProxyConfig.maxObservations`, `maxObservationsPerOrigin` or `maxUnverifiedObservations`: a
             * registration of [peer] was forwarded without Observe, and answered so (RFC 7641 §4.1), or under OSCORE
             * answered with 5.03. Or an observation of [peer] ended with 5.03 for one of a client with fewer.
             */
            PROXIED_OBSERVATIONS,

            /**
             * A request of [peer] to a `ForwardProxy` was not forwarded, since the client's requests to that server, or
             * to all of them, took their share of the Message IDs that the proxy has there ([MESSAGE_IDS_PER_PEER],
             * [MESSAGE_IDS]): answered with 4.29 and Max-Age (RFC 8516), or 5.03 where nobody verified its address.
             */
            PROXIED_MESSAGES_PER_CLIENT,
        }

        override fun toString(): String = "LimitReached(peer=$peer, limit=$limit)"
    }

    /**
     * Missing blocks of a Q-Block body (RFC 9177 §4.3, §4.4, §5) were asked for, by a server or a client
     * with Q-Block on. [isRequestedByPeer] is true when [peer] asked, with a 4.08 Request Entity Incomplete
     * listing blocks of an upload or a request for missing Q-Block2 blocks of a response, and this endpoint
     * sends [blocks] again; false when this endpoint asked [peer] for [blocks] the same ways. Many of these
     * towards one peer show a lossy path, for which RFC 9177 §7.2 suggests a smaller MAX_PAYLOADS.
     */
    public class QBlockRecovery internal constructor(
        override val peer: Endpoint,
        public val isRequestedByPeer: Boolean,
        public val blocks: List<Long>,
    ) : EndpointEvent {
        override fun toString(): String = "QBlockRecovery(peer=$peer, requestedByPeer=$isRequestedByPeer, blocks=$blocks)"
    }

    /**
     * A client with Q-Block on (`QBlockClientConfig`) uses RFC 7959 block-wise transfer instead of Q-Block
     * towards [peer] (RFC 9177 §4.1); [detail] says why: the probe was answered with 4.02 Bad Option, a Reset or a
     * response without Q-Block, or not at all, or the server rejected a Q-Block request with 4.02 or a Reset
     * before answering anything else, in which case that request is sent again with RFC 7959, but for a protected
     * POST or PATCH after a Reset, which fails (ADR 0008). Reported once per finding, not per request.
     */
    public class QBlockFallback internal constructor(
        override val peer: Endpoint,
        public val detail: String,
    ) : EndpointEvent {
        override fun toString(): String = "QBlockFallback(peer=$peer, detail=$detail)"
    }

    /**
     * A partially received Q-Block body from [peer], an upload on a server or a response body on a client,
     * was given up and its state dropped (RFC 9177 §4.3, §4.4, §7.2): its missing blocks were asked for
     * NON_MAX_RETRANSMIT times without success, no block came for NON_PARTIAL_TIMEOUT, the peer answered a
     * 4.08 with a Reset, or the peer's session ended; [detail] says which. On a client the request fails.
     *
     * A client reports it too for each attempt at the body of a large notification that failed (RFC 7959 §2.6), since a
     * request for one of its blocks got no answer or an error, or the representation kept changing. The observation goes on: it
     * takes the next notification or asks again.
     */
    public class PartialBodyDropped internal constructor(
        override val peer: Endpoint,
        public val detail: String,
    ) : EndpointEvent {
        override fun toString(): String = "PartialBodyDropped(peer=$peer, detail=$detail)"
    }

    /**
     * Requests may go round in a circle between proxies (RFC 8768): one of [peer] reached this server's
     * `ForwardProxy` with its Hop-Limit used up, and got 5.08 Hop Limit Reached, or a 5.08 for it came back that had
     * this proxy's name in it. A client can send a low Hop-Limit on purpose, so one alone means little. [detail]
     * names the server the request is for.
     */
    public class ProxyLoop internal constructor(
        override val peer: Endpoint,
        public val detail: String,
    ) : EndpointEvent {
        override fun toString(): String = "ProxyLoop(peer=$peer, detail=$detail)"
    }

    /**
     * A `CoapServer` finished a request from [peer]: one event per request message, each block of a Block1 or
     * Q-Block1 body included, also for a request that message security rejected or challenged, so it counts
     * OSCORE traffic, whose outer codes are all a [MessageInterceptor] sees.
     *
     * Every field is bounded, fit for a metric's labels: [method] and [responseCode] are the inner codes, as the
     * resource saw them (the outer method on the wire for a request message security could not read), and
     * [resourcePath] is the path in the resource tree of the resource the request named, never the Uri-Path the
     * client sent, and null when none exists (a 4.04), when message security rejected the request before its path
     * could be read, or when it answered a verified request with a freshness challenge instead of passing it on
     * (RFC 8613 Appendix B.1.2), which no resource saw, and for a request to a `ForwardProxy`, whose resource is
     * another server's.
     *
     * @property responseCode the code of the response the server sent, or with [isSuppressed] the one it left out
     *   because the client asked for no such response (No-Response, RFC 7967 §2). Null when the request got no
     *   response of its own: a Non-confirmable one rejected for an unrecognized critical option (RFC 7252 §5.4.1),
     *   a block in the middle of a Q-Block1 set (RFC 9177 §4.3), or a response a bound of the endpoint refused.
     * @property securityIdentity who message security authenticated, or null for a request without it.
     * @property duration from when the server started on the request to when its response went to the link, on the
     *   endpoint's `TimeSource`.
     */
    public class RequestCompleted internal constructor(
        override val peer: Endpoint,
        public val method: CoapCode,
        public val resourcePath: String?,
        public val responseCode: CoapCode?,
        public val isSuppressed: Boolean,
        public val securityIdentity: SecurityIdentity?,
        public val duration: Duration,
    ) : EndpointEvent {
        override fun toString(): String =
            "RequestCompleted(peer=$peer, method=$method, resource=$resourcePath, response=$responseCode" +
                (if (isSuppressed) " suppressed" else "") + ", identity=${securityIdentity?.description}, duration=$duration)"
    }

    /**
     * Message security on a `CoapServer`, or a resource that asks for fresh requests, did not let a request from [peer]
     * reach a handler, for [reason], and answered it with [responseCode]. Its [RequestCompleted] follows. [error] is what
     * the security layer threw for a request that failed verification; with kcoap-oscore its cause is the
     * `OscoreException`, whose `OscoreError` can be counted.
     */
    public class SecurityRejected internal constructor(
        override val peer: Endpoint,
        public val reason: Reason,
        public val responseCode: CoapCode,
        public val error: MessageSecurityException? = null,
    ) : EndpointEvent {
        /** Why a request was stopped. New reasons may be added in any minor release; use an `else` branch. */
        public enum class Reason {
            /**
             * The request failed verification, such as an unknown context, a replay or a failed decryption, and was
             * answered unprotected with Max-Age 0 (RFC 8613 §8.2).
             */
            VERIFICATION_FAILED,

            /**
             * The request verified, but the security layer answered it with a challenge instead of passing it on,
             * such as OSCORE's protected 4.01 with Echo after a reboot (RFC 8613 Appendix B.1.2). A client that
             * derives new keys with a server (Appendix B.2) causes one each time.
             */
            FRESHNESS_CHALLENGE,

            /**
             * The resource asks for fresh requests (`CoapResource.freshness`) and this one had no Echo value, a stale or
             * unknown one, or no protection; it was answered with 4.01 (RFC 9175 §2.3). The first request of a client
             * normally is, so do not alarm on it.
             */
            REQUEST_NOT_FRESH,
        }

        override fun toString(): String =
            "SecurityRejected(peer=$peer, reason=$reason, response=$responseCode" + (error?.let { ", error=${it.message}" } ?: "") + ")"
    }

    /**
     * A client was added to the observers of [path] (RFC 7641 §4.1), which for a resource behind a `ForwardProxy` is
     * the scheme, host and port of its server.
     */
    public class ObserverAdded internal constructor(
        override val peer: Endpoint,
        public val path: String,
    ) : EndpointEvent {
        override fun toString(): String = "ObserverAdded(peer=$peer, path=$path)"
    }

    /**
     * A client was removed from the observers of [path]; [reason] says why, a bounded set fit for counting, and
     * [detail], when there is one, adds what a log needs, such as the exception of a failed notification.
     */
    public class ObserverRemoved internal constructor(
        override val peer: Endpoint,
        public val path: String,
        public val reason: Reason,
        public val detail: String? = null,
    ) : EndpointEvent {
        /** Why an observer was removed. New reasons may be added in any minor release; use an `else` branch. */
        public enum class Reason {
            /** The client deregistered with a GET or FETCH carrying Observe 1 (RFC 7641 §3.6). */
            DEREGISTERED,

            /** The client answered a notification with a Reset (RFC 7641 §3.6, §4.5). */
            RESET,

            /** A Confirmable notification was not acknowledged after MAX_RETRANSMIT retransmissions (RFC 7641 §4.5). */
            NOT_ACKNOWLEDGED,

            /** The resource was removed, and its observers got a final 4.04 Not Found (RFC 7641 §3.2). */
            RESOURCE_REMOVED,

            /**
             * The registration or a notification was answered with an error code, which ends the observation
             * (RFC 7641 §3.2, §4.2), or with the 4.01 and Echo of an address check (RFC 9175 §2.4).
             */
            ERROR_RESPONSE,

            /**
             * The DTLS session or the connection that carried the observation ended (RFC 7252 §9.1.1, RFC 8323
             * §7.4).
             */
            SESSION_ENDED,

            /**
             * A notification or the registration's response could not be produced, protected or sent, as when
             * message security or its sequence-number store fails, or a link failed; [detail] says how.
             */
            FAILED,

            /**
             * The resource's `AccessPolicy` no longer permits the observer, which got a last 4.01 Unauthorized or 4.03
             * Forbidden (RFC 7641 §4.2).
             */
            ACCESS_REVOKED,

            /**
             * The security context of the registration is not in force any more: it was removed, replaced, evicted or
             * expired. The observer got nothing, since an error would have needed that context (RFC 8613 §8.3).
             */
            SECURITY_CONTEXT_GONE,
        }

        override fun toString(): String =
            "ObserverRemoved(peer=$peer, path=$path, reason=$reason" + (detail?.let { ", detail=$it" } ?: "") + ")"
    }
}
