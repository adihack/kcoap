package dev.kcoap.oscore

import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborReader
import dev.kcoap.cbor.CborType
import dev.kcoap.cbor.CborWriter
import dev.kcoap.coap.CoapMessage
import dev.kcoap.crypto.CryptoBackend
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * What [ClientRederivation] and [ServerRederivation] share of RFC 8613 Appendix B.2: the lengths of the random strings,
 * how they travel in 'kid context', and the derivation.
 */
internal object Rederivation {
    /** R1, R3 and S2: "typically, at least 8 bytes long". */
    const val NONCE_LENGTH: Int = 8

    /** The HMAC in R2 = S2 || HMAC(K_HMAC, S2), "truncated to 8 bytes" (Appendix B.2.1). */
    const val TAG_LENGTH: Int = 8

    /**
     * The longest R2 a client takes. The server chooses its length; every request carries R2 and R3 from then on, and
     * with IDs of a few bytes these still fit what the stack reserves for message security (`securityReserve` of
     * kcoap-coap).
     */
    const val MAX_R2_LENGTH: Int = 32

    /**
     * RFC 7252 §4.8.2: nobody waits longer for a response. So an R2 counts that long at least, and a body waits no
     * longer for a request under way.
     */
    val MAX_TRANSMIT_WAIT: Duration = 93.seconds

    /**
     * RFC 7252 §4.8.2: the last copy of a request goes out that long after the first. So a request that begins with an
     * R2 of this age still arrives while the server takes that, which is for [MAX_TRANSMIT_WAIT] at least.
     */
    val MAX_TRANSMIT_SPAN: Duration = 45.seconds

    /** [id] as 'kid context' while a run of the protocol is under way: "wrapped in a CBOR bstr". */
    fun wrap(id: ByteArray): ByteArray = CborWriter().writeBytes(id).toByteArray()

    /** What [wrap] was given, or null when [kidContext] is anything but one CBOR byte string. */
    fun unwrap(kidContext: ByteArray): ByteArray? = try {
        val reader = CborReader(kidContext)
        if (reader.peekType() == CborType.BYTES) reader.readBytes().takeIf { reader.isAtEnd } else null
    } catch (_: CborException) {
        null
    }

    /**
     * The R2 of response #1 (step 2), or null for a response like any other. One in 'kid context' differs from the ID
     * Context of the [context] that the request was protected in, which a server may repeat to it.
     */
    fun r2Of(response: CoapMessage, context: SecurityContext): ByteArray? {
        val kidContext = response.options.oscore?.let { OscoreOptionValue.decode(it).kidContext } ?: return null
        val own = checkNotNull(context.idContext)
        if (kidContext.contentEquals(own) || kidContext.contentEquals(wrap(own))) return null
        return unwrap(kidContext)?.takeIf { it.size in 1..MAX_R2_LENGTH }
            ?: throw OscoreException(OscoreError.DECODE_FAILED, "kid context is no R2 of 1 to $MAX_R2_LENGTH bytes")
    }

    /**
     * A context of [parameters] with [idContext], which nobody derived before: a part of it is random and was chosen
     * here, or the context only verifies. So its sequence numbers begin at 0 in a store of its own, which goes with it.
     *
     * Its identity names the peer without the ID Context. It is the same client or server after every run, for access
     * policies and for what a server keeps for a client.
     *
     * @throws OscoreException with [OscoreError.CONTEXT_NOT_FOUND] when [parameters] are destroyed, as they may be
     *   while a message is on its way through here.
     */
    suspend fun derive(
        parameters: SecurityContextParameters,
        idContext: ByteArray,
        isSent: Boolean,
        crypto: CryptoBackend,
    ): SecurityContext {
        val own = parameters.withIdContext(idContext, includeIdContext = isSent)
            ?: throw OscoreException(OscoreError.CONTEXT_NOT_FOUND, "the parameters ${parameters.name} are destroyed")
        try {
            val identity = OscoreIdentity(parameters.recipientId, idContext = null)
            return SecurityContext.derive(own, crypto, EphemeralSequenceNumberStore(), identity = identity)
        } finally {
            own.destroy()
        }
    }

    /** Refuses parameters whose ID Context is fixed, since Appendix B.2 makes a new one in each run. */
    fun requireNoIdContext(parameters: SecurityContextParameters) {
        require(parameters.idContext == null) { "Appendix B.2 chooses the ID Context, so $parameters must have none" }
    }
}
