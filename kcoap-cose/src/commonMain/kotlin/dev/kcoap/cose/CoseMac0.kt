package dev.kcoap.cose

import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborValue
import dev.kcoap.common.KcoapException
import dev.kcoap.common.constantTimeEquals
import dev.kcoap.cose.CoseException.Reason
import dev.kcoap.crypto.CryptoBackend
import kotlin.coroutines.cancellation.CancellationException

/**
 * COSE_Mac0 (RFC 9052 §6.2): a payload with a MAC under a key that both sides have.
 *
 * ```
 * val bytes = CoseMac0.create(payload, key, MacAlgorithm.HMAC_256_256, crypto).encode()
 * val payload = CoseMac0.decode(bytes).verify(key, MacAlgorithm.HMAC_256_256, crypto)
 * ```
 *
 * Whoever can check such a message can also make one, so it proves nothing to a third party.
 *
 * **[verify] is the only way to the payload.** The caller says which algorithm the key is for, and a message that names
 * another one is refused. So a forger cannot choose the one with the tag that is easiest to guess.
 */
public class CoseMac0 private constructor(private val message: CoseMessage) {
    /** The header parameters. The unprotected ones are not authenticated, and none is before [verify] has returned. */
    public val headers: CoseHeaders get() = message.headers

    /** Whether the payload travels on its own ("detached", RFC 9052 §6.2), so that [verify] has to be given it. */
    public val isDetached: Boolean get() = message.content == null

    /** The encoding, with CBOR tag 17 unless the reader knows what it gets. */
    public fun encode(isTagged: Boolean = true): ByteArray = message.encode(if (isTagged) TAG else null)

    /**
     * The payload, once the tag over it, the protected headers and [externalAad] has been verified (RFC 9052 §6.3).
     *
     * @param key the shared key, of [MacAlgorithm.keyLength] bytes. It stays the caller's.
     * @param externalAad what both sides know and the tag covers without being in the message (RFC 9052 §4.3).
     * @param detachedPayload the payload, when the message [isDetached]. Otherwise it must be null.
     * @throws CoseException when the message is not to be trusted, or the crypto backend fails.
     * @throws IllegalArgumentException when [key] has another length.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun verify(
        key: ByteArray,
        algorithm: MacAlgorithm,
        crypto: CryptoBackend,
        externalAad: ByteArray = ByteArray(0),
        detachedPayload: ByteArray? = null,
    ): ByteArray {
        requireLength(key, algorithm)
        headers.requireAlgorithm(algorithm.coseId)
        val payload = message.contentOr(detachedPayload)
        val expected = tagOf(headers, externalAad, payload, key, algorithm, crypto)
        if (!constantTimeEquals(expected, checkNotNull(message.authenticator))) {
            throw CoseException(Reason.AUTHENTICATION, "The MAC does not verify")
        }
        return payload.copyOf()
    }

    override fun toString(): String = "CoseMac0($headers, ${message.content?.size ?: "detached"} bytes)"

    public companion object {
        /** The CBOR tag of COSE_Mac0 (RFC 9052 §2, Table 1). */
        public const val TAG: Long = 17

        /**
         * Reads a message, tagged or not. Nothing in it is verified yet.
         *
         * @param understood the labels of the header parameters that the caller processes itself. A message that marks
         *   any other as critical is refused (RFC 9052 §3.1), a countersignature (label 7) included.
         * @throws CborException when [bytes] are no COSE_Mac0, or not in the encoding that kcoap reads: integers and
         *   lengths in their shortest form, no length left open, and in the headers no floating-point value and no
         *   integer beyond 2^63 - 1. RFC 9052 allows a sender all of these.
         * @throws CoseException when a critical header parameter is not understood.
         */
        @Throws(KcoapException::class)
        public fun decode(bytes: ByteArray, understood: Set<CborValue> = emptySet()): CoseMac0 {
            val message = CoseMessage.decode(bytes, "COSE_Mac0", TAG, size = 4)
            message.headers.requireUnderstood(understood)
            return CoseMac0(message)
        }

        /**
         * Authenticates [payload] with [key].
         *
         * @param key the shared key, of [MacAlgorithm.keyLength] random bytes. It stays the caller's.
         * @param headers further header parameters, such as a `kid`. The algorithm is added to the protected ones.
         * @param externalAad what the tag covers without being in the message (RFC 9052 §4.3).
         * @param isDetached whether the message leaves the payload out, for one that the receiver gets in another way.
         * @throws IllegalArgumentException when [key] has another length, or [headers] name another algorithm.
         * @throws CoseException when the crypto backend lacks the algorithm or fails.
         */
        @Throws(KcoapException::class, CancellationException::class)
        public suspend fun create(
            payload: ByteArray,
            key: ByteArray,
            algorithm: MacAlgorithm,
            crypto: CryptoBackend,
            headers: CoseHeaders = CoseHeaders(),
            externalAad: ByteArray = ByteArray(0),
            isDetached: Boolean = false,
        ): CoseMac0 {
            requireLength(key, algorithm)
            val complete = headers.withAlgorithm(algorithm.coseId)
            val tag = tagOf(complete, externalAad, payload, key, algorithm, crypto)
            return CoseMac0(CoseMessage(complete, if (isDetached) null else payload.copyOf(), tag))
        }

        internal fun requireLength(key: ByteArray, algorithm: MacAlgorithm) = require(key.size == algorithm.keyLength) {
            "$algorithm needs a key of ${algorithm.keyLength} bytes, not ${key.size} (RFC 9053 §3.1)"
        }

        /** The leftmost bytes of the HMAC (RFC 9053 §3.1) over the MAC_structure. */
        private suspend fun tagOf(
            headers: CoseHeaders,
            externalAad: ByteArray,
            payload: ByteArray,
            key: ByteArray,
            algorithm: MacAlgorithm,
            crypto: CryptoBackend,
        ): ByteArray {
            val authenticated = CoseStructures.macStructure(headers.encodeProtected(), externalAad, payload)
            return callingBackend { crypto.hmac(algorithm.hash, key, authenticated) }.copyOf(algorithm.tagLength)
        }
    }
}
