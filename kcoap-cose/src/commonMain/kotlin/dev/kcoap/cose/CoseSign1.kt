package dev.kcoap.cose

import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborValue
import dev.kcoap.common.KcoapException
import dev.kcoap.cose.CoseException.Reason
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.SignatureAlgorithm
import kotlin.coroutines.cancellation.CancellationException

/**
 * COSE_Sign1 (RFC 9052 §4.2): a payload with the signature of one signer.
 *
 * ```
 * val bytes = CoseSign1.sign(payload, keys.privateKey, crypto).encode()
 * // On the other side, which knows the signer's public key:
 * val payload = CoseSign1.decode(bytes).verify(publicKey, crypto)
 * ```
 *
 * **[verify] is the only way to the payload**, so whoever has it knows who signed it. The key is always the caller's,
 * and each key has one signature algorithm: ES256 for P-256, ES384 for P-384, EdDSA for Ed25519, and ML-DSA by its
 * parameter set where the backend has it. A message that names another one is refused, so it never chooses how it is
 * checked.
 *
 * Who has the message can make a second one of it that verifies too: the unprotected bucket is not signed, and an ECDSA
 * signature has a twin. So the payload identifies a message, and a hash of its bytes does not.
 */
public class CoseSign1 private constructor(private val message: CoseMessage) {
    /** The header parameters. The unprotected ones are not signed, and none is before [verify] has returned. */
    public val headers: CoseHeaders get() = message.headers

    /** Whether the payload travels on its own ("detached", RFC 9052 §4.2), so that [verify] has to be given it. */
    public val isDetached: Boolean get() = message.content == null

    /** The encoding, with CBOR tag 18 unless the reader knows what it gets. */
    public fun encode(isTagged: Boolean = true): ByteArray = message.encode(if (isTagged) TAG else null)

    /**
     * The payload, once the signature over it, the protected headers and [externalAad] has been verified (RFC 9052
     * §4.4).
     *
     * @param key the signer's public key, whose `alg` and `key_ops` count if it has them (RFC 9053 §2).
     * @param externalAad what both sides know and the signature covers without being in the message (RFC 9052 §4.3).
     * @param detachedPayload the payload, when the message [isDetached]. Otherwise it must be null.
     * @throws CoseException when the message is not to be trusted, or the crypto backend fails.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun verify(
        key: CoseKey,
        crypto: CryptoBackend,
        externalAad: ByteArray = ByteArray(0),
        detachedPayload: ByteArray? = null,
    ): ByteArray {
        val algorithm = key.verificationAlgorithm
            ?: throw CoseException(Reason.KEY, "$key verifies no signatures")
        headers.requireAlgorithm(algorithm.coseId, algorithm.fullySpecifiedCoseId)
        val payload = message.contentOr(detachedPayload)
        val signed = CoseStructures.sigStructure(headers.encodeProtected(), externalAad, payload)
        val isValid = callingBackend {
            crypto.verify(algorithm, key.rawPublicKey(), signed, checkNotNull(message.authenticator))
        }
        if (!isValid) throw CoseException(Reason.AUTHENTICATION, "The signature does not verify")
        return payload.copyOf()
    }

    override fun toString(): String = "CoseSign1($headers, ${message.content?.size ?: "detached"} bytes)"

    public companion object {
        /** The CBOR tag of COSE_Sign1 (RFC 9052 §2, Table 1). */
        public const val TAG: Long = 18

        /**
         * Reads a message, tagged or not. Nothing in it is verified yet.
         *
         * @param understood the labels of the header parameters that the caller processes itself. A message that marks
         *   any other as critical is refused (RFC 9052 §3.1), a countersignature (label 7) included.
         * @throws CborException when [bytes] are no COSE_Sign1, or not in the encoding that kcoap reads: integers and
         *   lengths in their shortest form, no length left open, and in the headers no floating-point value and no
         *   integer beyond 2^63 - 1. RFC 9052 allows a sender all of these.
         * @throws CoseException when a critical header parameter is not understood.
         */
        @Throws(KcoapException::class)
        public fun decode(bytes: ByteArray, understood: Set<CborValue> = emptySet()): CoseSign1 {
            val message = CoseMessage.decode(bytes, "COSE_Sign1", TAG, size = 4)
            message.headers.requireUnderstood(understood)
            return CoseSign1(message)
        }

        /**
         * Signs [payload] with [key], in the one algorithm of its type.
         *
         * @param headers further header parameters, such as a `kid`. The algorithm is added to the protected ones,
         *   under the names that RFC 9053 gives them (ES256, ES384, EdDSA). RFC 9864 deprecates these for names that
         *   say the curve too; to send ESP256, ESP384 or Ed25519, name it here.
         * @param externalAad what the signature covers without being in the message (RFC 9052 §4.3).
         * @param isDetached whether the message leaves the payload out, for one that the receiver gets in another way.
         * @throws IllegalArgumentException when [key] is of a type that does not sign, or [headers] name another
         *   algorithm.
         * @throws CoseException when the crypto backend lacks the algorithm or fails.
         */
        @Throws(KcoapException::class, CancellationException::class)
        public suspend fun sign(
            payload: ByteArray,
            key: PrivateKey,
            crypto: CryptoBackend,
            headers: CoseHeaders = CoseHeaders(),
            externalAad: ByteArray = ByteArray(0),
            isDetached: Boolean = false,
        ): CoseSign1 {
            val algorithm = SignatureAlgorithm.entries.firstOrNull { it.keyType == key.type }
            requireNotNull(algorithm) { "A ${key.type} key does not sign" }
            val complete = headers.withAlgorithm(algorithm.coseId, algorithm.fullySpecifiedCoseId)
            val signed = CoseStructures.sigStructure(complete.encodeProtected(), externalAad, payload)
            val signature = callingBackend { crypto.sign(algorithm, key, signed) }
            return CoseSign1(CoseMessage(complete, if (isDetached) null else payload.copyOf(), signature))
        }
    }
}
