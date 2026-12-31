package dev.kcoap.cose

import dev.kcoap.common.KcoapException
import dev.kcoap.common.asException
import dev.kcoap.crypto.AeadAuthenticationException
import dev.kcoap.crypto.UnsupportedAlgorithmException
import kotlin.coroutines.cancellation.CancellationException

/**
 * A COSE message (RFC 9052) that can be read and still is not accepted: its signature, MAC or tag does not verify, or
 * it asks for something that the key or this side does not allow. Bytes that are no COSE message are a
 * [dev.kcoap.cbor.CborException] instead. Both are a [KcoapException].
 *
 * The message of the exception is for the log of this side. It never quotes text of the peer's.
 */
public class CoseException(
    /** What is wrong, for an application that tells the cases apart. */
    public val reason: Reason,
    message: String,
    cause: Throwable? = null,
) : KcoapException(message, cause) {
    /** Why a message is not accepted. More may follow, so keep an `else`. */
    public enum class Reason {
        /**
         * The algorithm: the message names none in its protected bucket, or another than the key's, or the crypto
         * backend does not have it.
         */
        ALGORITHM,

        /** A header parameter that the message marks as critical is not understood here (RFC 9052 §3.1). */
        CRITICAL_HEADER,

        /** The key is not for this: it does not sign, its `alg` or `key_ops` forbid it, or it is no valid key. */
        KEY,

        /** The content or the nonce is missing, there twice, or of a length that the algorithm does not have. */
        CONTENT,

        /** The signature, MAC or authentication tag does not verify: another key, or somebody changed the message. */
        AUTHENTICATION,

        /** The crypto backend failed for a reason of its own, which is the cause. It says nothing about the message. */
        BACKEND,
    }
}

/** Runs [block], which calls a crypto backend, and turns what that throws into this module's exception (ADR 0011). */
internal inline fun <T> callingBackend(block: () -> T): T = try {
    block()
} catch (e: CancellationException) {
    throw e
} catch (e: UnsupportedAlgorithmException) {
    throw CoseException(CoseException.Reason.ALGORITHM, "This crypto backend does not have ${e.algorithm}", e)
} catch (e: AeadAuthenticationException) {
    throw CoseException(CoseException.Reason.AUTHENTICATION, "The message does not decrypt under this key", e)
} catch (e: IllegalArgumentException) {
    // What a backend throws for a key that is none, such as a point off its curve.
    throw CoseException(CoseException.Reason.KEY, "The key is not usable: ${e.message}", e)
} catch (thrown: Throwable) {
    val failure = thrown.asException()
    throw CoseException(CoseException.Reason.BACKEND, "The crypto backend failed: ${failure.message}", failure)
}
