package dev.kcoap.coap

/**
 * A request as the client application states it: method, target URI, further options and the whole body.
 * The client turns the URI into Uri-* options (RFC 7252 §6.4), splits a large body into Block1 transfers
 * and assigns token and Message ID. Immutable; build one with [Builder] or the client's method shortcuts. Two
 * requests are equal when method, URI, options, body (by content), [isConfirmable], [bypassesCache] and [avoidsQBlock]
 * are, as two [CoapResponse]s are by their parts.
 *
 * A FETCH has a Content-Format, which RFC 8132 §2.3.1 requires, and so has a PATCH or iPATCH with a body, whose changes
 * are "represented in a format identified by a media type" (§3): without one the server cannot know what is asked.
 * Building one without throws [IllegalArgumentException].
 *
 * @property options options besides those the URI gives, such as Accept or Content-Format.
 * @property isConfirmable whether the request goes in a Confirmable message (RFC 7252 §4.2) or a
 *   Non-confirmable one (§4.3): a hint for datagram transports only, since a reliable transport has no
 *   message types and ignores it (RFC 8323 §3.2).
 * @property bypassesCache whether the client asks the server even if it keeps a fresh response, with kcoap-coap's
 *   `CoapClientConfig.responseCache`. The new response takes the place of the kept one. No part of the message, and without
 *   a cache it changes nothing.
 * @property avoidsQBlock whether the client sends this request with Block1 and Block2 (RFC 7959) even where kcoap-coap's
 *   `CoapClientConfig.qBlock` turns Q-Block on, and without asking first whether the server has it: for a resource that
 *   does not take it, on a server that otherwise does. No part of the message. EDHOC's messages are sent like that.
 */
public class CoapRequest(
    public val method: CoapCode,
    public val uri: CoapUri,
    public val options: OptionSet = OptionSet.EMPTY,
    payload: ByteArray = ByteArray(0),
    public val isConfirmable: Boolean = true,
    public val bypassesCache: Boolean = false,
    public val avoidsQBlock: Boolean = false,
) {
    private val body = payload.copyOf()

    init {
        require(method.isRequest) { "$method is not a request method" }
        // The typed property, so that a value of a length no Content-Format has counts as none (RFC 7252 §5.4.3).
        if (options.contentFormat == null) {
            require(method != CoapCode.FETCH) { "A FETCH needs a Content-Format (RFC 8132 §2.3.1)" }
            require(payload.isEmpty() || (method != CoapCode.PATCH && method != CoapCode.IPATCH)) {
                "The body of a PATCH or iPATCH needs a Content-Format (RFC 8132 §3)"
            }
        }
    }

    /** The whole body; a copy. */
    public val payload: ByteArray get() = body.copyOf()

    public val payloadSize: Int get() = body.size

    /** A builder starting from this request. */
    public fun toBuilder(): Builder = Builder(method, uri).also {
        it.options { addAll(options) }
        it.payload = body.copyOf()
        it.isConfirmable = isConfirmable
        it.bypassesCache = bypassesCache
        it.avoidsQBlock = avoidsQBlock
    }

    override fun equals(other: Any?): Boolean =
        other is CoapRequest && method == other.method && uri == other.uri && options == other.options &&
            body.contentEquals(other.body) && isConfirmable == other.isConfirmable &&
            bypassesCache == other.bypassesCache && avoidsQBlock == other.avoidsQBlock

    override fun hashCode(): Int {
        var result = method.value
        result = 31 * result + uri.hashCode()
        result = 31 * result + options.hashCode()
        result = 31 * result + body.contentHashCode()
        result = 31 * result + isConfirmable.hashCode()
        result = 31 * result + bypassesCache.hashCode()
        return 31 * result + avoidsQBlock.hashCode()
    }

    override fun toString(): String = buildString {
        append(method).append(' ').append(uri)
        if (!options.isEmpty()) append(' ').append(options)
        if (body.isNotEmpty()) append(' ').append(body.size).append(" bytes")
        if (!isConfirmable) append(" NON")
        if (bypassesCache) append(" bypassing the cache")
        if (avoidsQBlock) append(" without Q-Block")
    }

    /** Builds a [CoapRequest]. */
    public class Builder(public val method: CoapCode, public val uri: CoapUri) {
        private val options = OptionSet.Builder()

        /** The body; Block1 splits it when it does not fit one message. */
        public var payload: ByteArray = ByteArray(0)

        /** Confirmable (RFC 7252 §4.2) unless set to false. */
        public var isConfirmable: Boolean = true

        /** Asks the server even if the client keeps a fresh response ([CoapRequest.bypassesCache]) once set to true. */
        public var bypassesCache: Boolean = false

        /** Sends the request without Q-Block wherever that is on ([CoapRequest.avoidsQBlock]) once set to true. */
        public var avoidsQBlock: Boolean = false

        /** Adds or changes options in [block]. */
        public fun options(block: OptionSet.Builder.() -> Unit): Builder = apply { options.apply(block) }

        /** Sets a UTF-8 text body. */
        public fun payload(text: String): Builder = apply { payload = text.encodeToByteArray() }

        /** Sets Content-Format (RFC 7252 §5.10.3), which a FETCH and the body of a PATCH or iPATCH need. */
        public fun contentFormat(format: Int): Builder = options { contentFormat(format) }

        /** Sets Accept (RFC 7252 §5.10.4); the server answers 4.06 if it cannot comply. */
        public fun accept(format: Int): Builder = options { accept(format) }

        /** Sends the request Non-confirmable (RFC 7252 §4.3). */
        public fun nonConfirmable(): Builder = apply { isConfirmable = false }

        /**
         * @throws IllegalArgumentException for a FETCH, or a PATCH or iPATCH body, without Content-Format
         *   (RFC 8132 §2.3.1, §3).
         */
        public fun build(): CoapRequest =
            CoapRequest(method, uri, options.build(), payload, isConfirmable, bypassesCache, avoidsQBlock)
    }
}
