package dev.kcoap.coap.server

import dev.kcoap.coap.CoapCode
import kotlin.time.Duration

/**
 * How recently a request must have been made before a resource acts on it (RFC 9175 §2.3), so that a request an
 * attacker holds back and delivers later has no effect. Set it with [CoapResource.freshness], or in the DSL:
 *
 * ```
 * resource("lock") {
 *     freshness = RequestFreshness(within = 30.seconds)
 *     post { CoapResponse.changed() }
 * }
 * ```
 *
 * The server answers a covered request without a fresh Echo value with 4.01 and such a value, before anything acts on
 * it, and even if the request asks for no such response (No-Response, RFC 7967). `CoapClient` then repeats the request
 * with the value by itself, so its caller sees one longer call. Only a request that message security (OSCORE), DTLS or
 * TLS protects can be fresh (§2.3); any other gets a 4.01 without Echo. The [AccessPolicy] decides first. A success
 * brings the newest value along, so a client that sends one request after the other is asked only once.
 *
 * Every block of an upload must be fresh, and covered requests use Block1 and Block2, never Q-Block. Freshness is no
 * replay protection: until [within] is over a value serves any number of requests (§2.4 item 1). It is OSCORE's replay
 * window that keeps one request from running twice.
 *
 * @property within how long after the server made an Echo value a request may return it; a client has at least three
 *   quarters of it. A lost message is sent again after up to 3 seconds, then after up to 6 more (RFC 7252 §4.2), so 10
 *   seconds allow for one loss and 30 seconds for two. [Duration.INFINITE] with [CoapResource.expireEchoValues] asks for
 *   requests made since an event instead.
 * @param methods the methods covered; null, the default, for every method but GET and FETCH (§2.4 item 1).
 * @throws IllegalArgumentException if [within] is not positive or [methods] has a code that is not a request.
 */
public class RequestFreshness(public val within: Duration, methods: Set<CoapCode>? = null) {
    /** The methods covered, or null for every method but GET and FETCH. */
    public val methods: Set<CoapCode>? = methods?.toSet()

    init {
        require(within.isPositive()) { "within must be positive: $within" }
        this.methods?.forEach { require(it.isRequest) { "$it is not a method" } }
    }

    /** Whether a request with [method] must be fresh. */
    internal fun covers(method: CoapCode): Boolean = methods?.contains(method) ?: (method != CoapCode.GET && method != CoapCode.FETCH)

    override fun toString(): String = "RequestFreshness(within=$within, methods=${methods ?: "all but GET and FETCH"})"

    public companion object {
        /** Covers no method: for a resource below one that asks for fresh requests. */
        public val NotRequired: RequestFreshness = RequestFreshness(Duration.INFINITE, emptySet())
    }
}
