package dev.kcoap.edhoc

import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborBool
import dev.kcoap.cbor.CborInt
import dev.kcoap.cbor.CborText
import dev.kcoap.cbor.CborValue
import dev.kcoap.cbor.CborWriter
import dev.kcoap.common.KcoapException
import kotlin.jvm.JvmOverloads

/**
 * An EDHOC error message, RFC 9528 §6: the CBOR sequence `( ERR_CODE : int, ERR_INFO : any )`.
 *
 * Error messages are always fatal for the session that sends them. The codes of RFC 9528 Table 3 have
 * typed accessors: [diagnostic] for code 1 and [cipherSuites] (SUITES_R) for code 2.
 */
public class EdhocError(
    /** ERR_CODE. 0 is reserved for success and never appears on the wire (RFC 9528 §6.1). */
    public val code: Int,
    /** ERR_INFO; its type depends on [code]. */
    public val info: CborValue,
) {
    /** The diagnostic text of an unspecified error (code 1, RFC 9528 §6.2), or null. */
    public val diagnostic: String? get() = if (code == UNSPECIFIED_ERROR) (info as? CborText)?.value else null

    /**
     * SUITES_R of a wrong-selected-cipher-suite error (code 2, RFC 9528 §6.3), or null when the code is
     * different or ERR_INFO is not of type `suites`. The order carries no meaning.
     */
    public val cipherSuites: List<Int>? get() = if (code == WRONG_SELECTED_CIPHER_SUITE) suitesOf(info) else null

    /** The error message bytes. */
    public fun encode(): ByteArray = CborWriter().writeInt(code).write(info).toByteArray()

    override fun equals(other: Any?): Boolean = other is EdhocError && code == other.code && info == other.info

    override fun hashCode(): Int = 31 * code + info.hashCode()

    override fun toString(): String {
        val meaning = when {
            code == WRONG_SELECTED_CIPHER_SUITE && cipherSuites != null ->
                "wrong selected cipher suite, supported: $cipherSuites"
            code == UNKNOWN_CREDENTIAL_REFERENCED -> "unknown credential referenced"
            else -> "$info"
        }
        return "EdhocError($code, $meaning)"
    }

    public companion object {
        /** Reserved for success; internal use only (RFC 9528 §6.1). */
        public const val SUCCESS: Int = 0

        /** RFC 9528 §6.2; ERR_INFO is a text string. */
        public const val UNSPECIFIED_ERROR: Int = 1

        /** RFC 9528 §6.3; ERR_INFO is SUITES_R. */
        public const val WRONG_SELECTED_CIPHER_SUITE: Int = 2

        /** RFC 9528 §6.4; ERR_INFO is `true`. */
        public const val UNKNOWN_CREDENTIAL_REFERENCED: Int = 3

        /** Error code 1 with a human-readable [diagnostic] in English. */
        public fun unspecified(diagnostic: String): EdhocError = EdhocError(UNSPECIFIED_ERROR, CborText(diagnostic))

        /**
         * Error code 2 with SUITES_R. A single suite is encoded as an int, several as an array
         * (RFC 9528 §6.3).
         */
        public fun wrongSelectedCipherSuite(suitesR: List<Int>): EdhocError {
            require(suitesR.isNotEmpty()) { "SUITES_R needs at least one cipher suite" }
            return EdhocError(WRONG_SELECTED_CIPHER_SUITE, encodeSuites(suitesR))
        }

        /** Error code 3 (RFC 9528 §6.4). */
        public fun unknownCredentialReferenced(): EdhocError = EdhocError(UNKNOWN_CREDENTIAL_REFERENCED, CborBool(true))

        /**
         * Parses an error message.
         *
         * @throws EdhocException when [bytes] is not an error message.
         */
        @Throws(KcoapException::class)
        public fun decode(bytes: ByteArray): EdhocError {
            val reader = MessageReader(bytes, "error message")
            val code = reader.readInt()
            val info = reader.readValue()
            reader.expectEnd()
            return EdhocError(code, info)
        }

        /** `suites = [ 2* int ] / int` (RFC 9528 §5.2.1). */
        internal fun encodeSuites(suites: List<Int>): CborValue =
            if (suites.size == 1) CborInt(suites[0].toLong()) else CborArray(suites.map { CborInt(it.toLong()) })

        /** Null unless [value] is `[ 2* int ] / int` with values in the Int range. */
        internal fun suitesOf(value: CborValue): List<Int>? = when (value) {
            is CborInt -> value.value.toIntOrNull()?.let(::listOf)
            is CborArray -> if (value.size < 2) {
                null
            } else {
                value.items.map { item -> (item as? CborInt)?.value?.toIntOrNull() ?: return null }
            }
            else -> null
        }

        private fun Long.toIntOrNull(): Int? = if (this in Int.MIN_VALUE..Int.MAX_VALUE) toInt() else null
    }
}

/**
 * An EDHOC session failed. [error] is what RFC 9528 §6 says to tell the peer, and [errorMessage] is that
 * error message encoded, ready to send, or null when nothing may be sent. Like the exceptions of kcoap's other
 * protocols, it is a [KcoapException].
 *
 * Messages and diagnostics never contain key material or secret-dependent detail. When the peer fails to
 * authenticate (its credential is not trusted or does not fit the cipher suite, a certificate chain is
 * rejected, or Signature_or_MAC_2 or _3 does not verify), [error] is the same error code 1 with the
 * diagnostic "Authentication failed" whatever the reason, so a probing peer cannot learn which credentials
 * are trusted; [message] keeps the precise reason for this side's logs. Error code 3 for an unknown 'kid'
 * or 'x5t' is the exception ([CredentialResolver] explains it).
 */
public open class EdhocException(
    /** The error to report: what the peer is told, and why this side failed. */
    public val error: EdhocError,
    message: String = error.diagnostic ?: error.toString(),
    cause: Throwable? = null,
) : KcoapException(message, cause) {
    /** ERR_CODE of [error]. */
    public val errorCode: Int get() = error.code

    /**
     * The error message to send to the peer, or null when there is nothing to answer: the peer sent an
     * error itself (RFC 9528 §6), or the failure happened before any message was received.
     */
    public open val errorMessage: ByteArray? get() = if (isReply) error.encode() else null

    /**
     * Whether the same handshake may succeed later, since the peer refused nothing: it was busy, failed itself, or was
     * not reached by a proxy in between. Nothing protects what says so, so it is a reason to try again after a while and
     * no more. False for every failure of EDHOC itself.
     */
    public open val isTransient: Boolean get() = false

    /** False when no peer message is waiting for an answer, as when creating message_1 fails. */
    internal var isReply: Boolean = true

    internal companion object {
        fun unspecified(diagnostic: String, cause: Throwable? = null): EdhocException =
            EdhocException(EdhocError.unspecified(diagnostic), cause = cause)

        fun malformed(what: String, cause: Throwable? = null): EdhocException =
            unspecified("Malformed $what", cause)

        /**
         * The peer did not authenticate. Every such failure sends the same error, error code 1 with
         * [AUTHENTICATION_FAILED] (RFC 9528 §6.2), so the answer does not tell a probing Initiator which
         * credentials this side trusts; [detail] says why, as the exception message, for local logs only.
         */
        fun authenticationFailed(detail: String, cause: Throwable? = null): EdhocException =
            EdhocException(EdhocError.unspecified(AUTHENTICATION_FAILED), detail, cause)

        /** The diagnostic of every peer-authentication failure on the wire. */
        const val AUTHENTICATION_FAILED: String = "Authentication failed"

        /**
         * This side's crypto backend lacks [algorithm]: a local failure, not the peer's, which the
         * diagnostic says rather than blaming the peer's input.
         */
        fun unavailable(algorithm: String, cause: Throwable? = null): EdhocException =
            unspecified("$algorithm is not available in this crypto backend", cause)
    }
}

/**
 * The peer sent an EDHOC error message instead of the expected message. No error is sent back
 * ([errorMessage] is null): error messages are never answered (RFC 9528 §6, §6.1).
 *
 * The session is aborted, except in one case, which [retryWith] tells apart: the Responder answered
 * message_1 with error code 2 and SUITES_R names a suite the Initiator prefers and its crypto backend runs
 * (RFC 9528 §6.3.1). Then the Initiator is back at [EdhocPhase.START] with that suite selected, and
 * [EdhocInitiator.createMessage1] starts the next attempt.
 */
public class EdhocPeerErrorException @JvmOverloads constructor(
    error: EdhocError,
    /**
     * The suite selected for the next message_1 when the Initiator can retry after error code 2
     * (RFC 9528 §6.3.1), or null when the session is aborted.
     */
    public val retryWith: CipherSuite? = null,
    /** Whether the peer said that the failure was its own: over CoAP with a 5.00 (RFC 9528 Appendix A.2.3). */
    override val isTransient: Boolean = false,
) : EdhocException(
    error,
    "The peer sent $error" +
        if (error.code == EdhocError.UNKNOWN_CREDENTIAL_REFERENCED) ": it does not know this side's credential" else "",
) {
    override val errorMessage: ByteArray? get() = null
}
