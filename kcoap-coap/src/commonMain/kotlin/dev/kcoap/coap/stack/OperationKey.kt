package dev.kcoap.coap.stack

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOption
import dev.kcoap.coap.CoapOptions
import dev.kcoap.transport.Endpoint

/**
 * What a request of a peer asks for: two requests with equal keys ask for the same thing, so what one of them started
 * or got may serve the other. A client shares one observation between the collectors of one key, a server finds the
 * representation a request for a later block continues, and an upload its earlier blocks.
 *
 * The key is the cache key of RFC 7252 §5.4.2, for one [peer] and message-security [identity], so neither shares
 * anything with another: the method, and every option except
 * - the elective NoCacheKey ones, such as Size1, Size2 and Echo;
 * - Block1, Block2, Q-Block1, Q-Block2 and Observe, which steer a transfer of what is asked for (RFC 7959 §2.4,
 *   RFC 9175 §3.3, RFC 9177 §4.3). Request-Tag stays, so uploads with different tags are different operations;
 * - No-Response, which says what the client wants to hear of the operation, and which an upload may carry on some
 *   blocks only (RFC 7967 §2);
 * - If-None-Match where Block1 may have taken it off the later blocks of the operation (RFC 7959 §2.10): on every
 *   method but GET, unless the request uses Q-Block, whose blocks all have the same options.
 *
 * The body of a FETCH is part of the key too (RFC 8132 §2), when the request carries it whole ([of]). A block of a body
 * uploaded with Block1 or Q-Block1 is not the body, and the requests for later blocks of the response to such an upload
 * carry none (RFC 7959 §2.7, RFC 9177 §4.7), so the keys of all of these leave the body out and agree; their
 * Request-Tag tells them apart.
 */
internal class OperationKey private constructor(
    val peer: Endpoint,
    val identity: Any?,
    val method: Int,
    val options: List<CoapOption>,
    /** The body of a FETCH, or null when the key has none. */
    private val body: ByteArray?,
) {
    /** How many bytes of a FETCH's body the key keeps. */
    val bodySize: Int get() = body?.size ?: 0

    private val hash = (((peer.hashCode() * 31 + identity.hashCode()) * 31 + method) * 31 + options.hashCode()) * 31 + body.contentHashCode()

    /**
     * Whether this request, which has no body, may continue what [other] started if it left out what [other] had: the
     * body of a FETCH, and the Request-Tag (RFC 9177 §4.7, Figure 12). A Request-Tag it does have must be the same;
     * libcoap repeats it, and leaves out the body only. Only safe for the one candidate it fits, since what it left out
     * would have told several apart.
     */
    fun mayContinue(other: OperationKey): Boolean = body == null && peer == other.peer && identity == other.identity && method == other.method &&
        (options == other.options || options == other.options.filter { it.number != CoapOptions.REQUEST_TAG.number })

    /**
     * This key without the ETags the request named. They say what the client already has, not what it asks for, so two
     * requests that differ in them alone are answered with the same representation. A server finds the body of a response
     * by this one, since the requests for the rest of the body leave the ETags out (RFC 9177 §4.4): by the full key they would
     * get the rest of an older body, whose request had named none.
     */
    fun withoutETags(): OperationKey =
        if (options.none { it.number == CoapOptions.ETAG.number }) {
            this
        } else {
            OperationKey(peer, identity, method, options.filter { it.number != CoapOptions.ETAG.number }, body)
        }

    override fun equals(other: Any?): Boolean = this === other || other is OperationKey && hash == other.hash &&
        peer == other.peer && identity == other.identity && method == other.method && options == other.options &&
        body.contentEquals(other.body)

    override fun hashCode(): Int = hash

    /** Neither option values nor the body, which message security may have protected. */
    override fun toString(): String = "OperationKey($peer, method=$method, ${options.size} options, body=$bodySize bytes)"

    companion object {
        /** The key of [request] from or to [peer], which message security authenticated as [identity], null without it. */
        fun of(peer: Endpoint, identity: Any?, request: CoapMessage): OperationKey {
            val carriesBody = request.code == CoapCode.FETCH && request.payloadSize > 0 &&
                CoapOptions.BLOCK1.number !in request.options && CoapOptions.Q_BLOCK1.number !in request.options
            return OperationKey(peer, identity, request.code.value, optionsOf(request), if (carriesBody) request.payload else null)
        }

        /**
         * The key every block of an upload of [request]'s body to [peer] has at the server, whatever the body: two
         * uploads with equal ones need different Request-Tags (RFC 9175 §3.5.2).
         */
        fun ofUpload(peer: Endpoint, request: CoapMessage): OperationKey =
            OperationKey(peer, null, request.code.value, optionsOf(request), body = null)

        private fun optionsOf(request: CoapMessage): List<CoapOption> {
            val hasSameOptions = request.code == CoapCode.GET ||
                CoapOptions.Q_BLOCK1.number in request.options || CoapOptions.Q_BLOCK2.number in request.options
            return request.options.filter { option ->
                val number = option.number
                val electiveNoCacheKey = number % 2 == 0 && (number and 0x1e) == 0x1c
                number !in STEERING && !electiveNoCacheKey && (hasSameOptions || number != CoapOptions.IF_NONE_MATCH.number)
            }
        }

        private val STEERING = setOf(
            CoapOptions.BLOCK1, CoapOptions.BLOCK2, CoapOptions.Q_BLOCK1, CoapOptions.Q_BLOCK2, CoapOptions.OBSERVE, CoapOptions.NO_RESPONSE,
        ).map { it.number }.toSet()
    }
}
