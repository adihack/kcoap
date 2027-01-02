package dev.kcoap.coap

import dev.kcoap.common.InternalKcoapApi
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * A response as the application sees it: code, options and the whole body. Block-wise transfers are
 * already reassembled, and the messaging-layer fields (type, Message ID, token) are not part of it.
 *
 * A server resource returns one; a client receives one. Immutable. That of a resource may have a [BodySource] for its body
 * ([content]), which the server reads while it sends it.
 */
public class CoapResponse private constructor(
    public val code: CoapCode,
    public val options: OptionSet,
    /** Shared with the responses and messages derived from this one, so never changed and never handed out. */
    private val body: ByteArray,
    /** What the body is read from when a resource streams it, and [body] is empty; null for every other response. */
    @InternalKcoapApi
    public val source: BodySource?,
) {
    public constructor(
        code: CoapCode,
        options: OptionSet = OptionSet.EMPTY,
        payload: ByteArray = ByteArray(0),
    ) : this(code, options, payload.copyOf(), source = null)

    init {
        require(code.isResponse) { "$code is not a response code" }
    }

    /**
     * The whole body; a copy.
     *
     * @throws IllegalStateException for a response with a [BodySource], which only a resource that made one gets to see.
     */
    public val payload: ByteArray get() = held().copyOf()

    public val payloadSize: Int get() = source?.size?.toInt() ?: body.size

    private fun held(): ByteArray {
        check(source == null) { "The body of this response is read from $source" }
        return body
    }

    /** Whether the code is 2.xx. */
    public val isSuccess: Boolean get() = code.isSuccess

    /** The Content-Format option, or null. */
    public val contentFormat: Int? get() = options.contentFormat

    /**
     * How long the server asks the client to wait before it sends this request, or a similar one, again: the
     * Max-Age of a 4.29 Too Many Requests (RFC 8516 §4) or of a 5.03 Service Unavailable (RFC 7252
     * §5.9.3.4), or 60 seconds, Max-Age's default (RFC 7252 §5.10.5), when it carries none; null for every other
     * code. RFC 8516 §1 counts a request with the same method and URI as similar, and lets the application
     * decide for others. `RetryAfter` in kcoap-coap waits it out and repeats the request.
     */
    public val retryAfter: Duration?
        get() = if (code == CoapCode.TOO_MANY_REQUESTS || code == CoapCode.SERVICE_UNAVAILABLE) options.maxAge.seconds else null

    /** The body as UTF-8 text. */
    public fun payloadAsText(): String = held().decodeToString()

    /** A copy with [block] applied to its options. */
    public fun withOptions(block: OptionSet.Builder.() -> Unit): CoapResponse =
        CoapResponse(code, options.toBuilder().apply(block).build(), body, source)

    /**
     * The bytes of the body from [start] until [end], so that a server need not copy, or read, all of it for each block.
     *
     * @throws IllegalStateException when the [BodySource] gives another number of bytes.
     */
    @InternalKcoapApi
    public suspend fun payloadSlice(start: Int, end: Int): ByteArray =
        source?.readExactly(start.toLong(), end - start) ?: body.copyOfRange(start, end)

    /** This response with the body its [BodySource] gives, read whole, if it has one. */
    @InternalKcoapApi
    public suspend fun held(maxSize: Int): CoapResponse {
        val source = source?.takeIf { it.size <= maxSize } ?: return this
        return CoapResponse(code, options, source.readExactly(0, source.size.toInt()), source = null)
    }

    /**
     * This response as a message with [token], for the stack to send: the type and Message ID are placeholders
     * that the messaging layer replaces (RFC 7252 §4), and a reliable transport has neither (RFC 8323 §3.2).
     */
    @InternalKcoapApi
    public fun toMessage(token: ByteArray): CoapMessage =
        CoapMessage.sharing(CoapMessageType.CON, code, 0, token.copyOf(), options, held())

    /** Two with a [BodySource] are equal when their options are: the ETag among them names the body. */
    override fun equals(other: Any?): Boolean =
        other is CoapResponse && code == other.code && options == other.options &&
            source?.size == other.source?.size && body.contentEquals(other.body)

    override fun hashCode(): Int = 31 * (31 * code.value + options.hashCode()) + body.contentHashCode()

    /** `2.05 Content [Content-Format: 0] 12 bytes`; the payload itself is never shown. */
    override fun toString(): String = buildString {
        append(code)
        if (!options.isEmpty()) append(' ').append(options)
        if (payloadSize > 0) append(' ').append(payloadSize).append(" bytes")
    }

    public companion object {
        /** 2.05 Content with [payload] in [contentFormat]. */
        public fun content(payload: ByteArray, contentFormat: Int? = null): CoapResponse =
            CoapResponse(CoapCode.CONTENT, contentFormatOption(contentFormat), payload)

        /** 2.05 Content with UTF-8 [text], `text/plain` unless another [contentFormat] is given. */
        public fun content(text: String, contentFormat: Int = ContentFormat.TEXT_PLAIN): CoapResponse =
            content(text.encodeToByteArray(), contentFormat)

        /**
         * 2.05 Content with a body that the server reads from [body] while it sends it, so that it holds no more of it than
         * the blocks on their way, however many clients get it:
         *
         * ```
         * val firmware = FileSource(channel)
         * resource("firmware") { get { CoapResponse.content(firmware, etag = version, ContentFormat.OCTET_STREAM) } }
         * ```
         *
         * [etag], of 1 to 8 bytes, names this body, as RFC 7252 §5.10.6 says, and another one for other bytes: the server
         * does not read all of it to make one. A client may come back for its next block when the server no longer keeps the
         * response. The handler then runs again, and the client goes on if the ETag is the same.
         *
         * @throws IllegalArgumentException when [body] is larger than [BodySource.MAX_SIZE], or for an [etag] of another
         *   length.
         */
        public fun content(body: BodySource, etag: ByteArray, contentFormat: Int? = null): CoapResponse {
            require(body.size in 0..BodySource.MAX_SIZE) { "A body of ${body.size} bytes cannot be sent in blocks" }
            require(etag.size in 1..MAX_ETAG_LENGTH) { "An ETag has 1 to 8 bytes, not ${etag.size}" }
            val options = contentFormatOption(contentFormat).toBuilder().etag(etag).build()
            return CoapResponse(CoapCode.CONTENT, options, ByteArray(0), body)
        }

        /** 2.01 Created (RFC 7252 §5.9.1.1), with the Location-Path of the new resource. */
        public fun created(vararg locationPath: String): CoapResponse =
            CoapResponse(CoapCode.CREATED, OptionSet.build { locationPath.forEach { locationPath(it) } })

        /** 2.04 Changed (RFC 7252 §5.9.1.4). */
        public fun changed(): CoapResponse = CoapResponse(CoapCode.CHANGED)

        /** 2.02 Deleted (RFC 7252 §5.9.1.2). */
        public fun deleted(): CoapResponse = CoapResponse(CoapCode.DELETED)

        /**
         * An error response; [diagnostic] becomes the RFC 7252 §5.5.2 diagnostic payload, which is UTF-8
         * text for developers and SHOULD be empty when it adds nothing to the code.
         */
        public fun error(code: CoapCode, diagnostic: String? = null): CoapResponse {
            require(code.isClientError || code.isServerError) { "$code is not an error code" }
            return CoapResponse(code, OptionSet.EMPTY, diagnostic?.encodeToByteArray() ?: ByteArray(0))
        }

        /**
         * 4.29 Too Many Requests (RFC 8516 §3), for a client that sends requests more often than the server can or
         * will handle: its Max-Age is [retryAfter] in whole seconds, rounded up so the client never comes back too
         * early, and at most 2^32 - 1 (RFC 7252 §5.10.5); the client should not send a similar request before that
         * (RFC 8516 §4). [diagnostic] becomes the diagnostic payload (RFC 7252 §5.5.2), which may say more about
         * the overload. RFC 8516 §3 keeps 4.29 for the clients that send too often; an overload that all clients
         * cause gets 5.03 Service Unavailable, with Max-Age as well.
         *
         * @throws IllegalArgumentException when [retryAfter] is negative.
         */
        public fun tooManyRequests(retryAfter: Duration, diagnostic: String? = null): CoapResponse {
            require(!retryAfter.isNegative()) { "Retry-after must not be negative: $retryAfter" }
            val whole = retryAfter.inWholeSeconds
            val seconds = if (retryAfter.isInfinite() || whole >= MAX_AGE_LIMIT) {
                MAX_AGE_LIMIT
            } else {
                whole + if (retryAfter > whole.seconds) 1 else 0
            }
            return error(CoapCode.TOO_MANY_REQUESTS, diagnostic).withOptions { maxAge(seconds) }
        }

        /**
         * The response [message] carries: its code, options and payload, without the messaging-layer fields.
         *
         * @throws IllegalArgumentException when [message] has no response code (RFC 7252 §5.9), such as a request
         *   or an Empty message.
         */
        public fun from(message: CoapMessage): CoapResponse =
            CoapResponse(message.code, message.options, message.payloadBytes, source = null)

        /** RFC 7252 §5.10.5: Max-Age is an unsigned integer of up to 4 bytes. */
        private const val MAX_AGE_LIMIT: Long = 0xFFFF_FFFFL

        private const val MAX_ETAG_LENGTH = 8

        private fun contentFormatOption(format: Int?): OptionSet =
            if (format == null) OptionSet.EMPTY else OptionSet.build { contentFormat(format) }
    }
}
