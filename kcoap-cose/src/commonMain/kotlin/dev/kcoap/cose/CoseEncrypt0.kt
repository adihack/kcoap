package dev.kcoap.cose

import dev.kcoap.cbor.CborBytes
import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborValue
import dev.kcoap.cbor.toCbor
import dev.kcoap.common.KcoapException
import dev.kcoap.cose.CoseException.Reason
import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.CryptoBackend
import kotlin.coroutines.cancellation.CancellationException

/**
 * COSE_Encrypt0 (RFC 9052 §5.2): a content encrypted and authenticated under a key that both sides have.
 *
 * ```
 * val bytes = CoseEncrypt0.encrypt(plaintext, key, AeadAlgorithm.A256GCM, crypto).encode()
 * val plaintext = CoseEncrypt0.decode(bytes).decrypt(key, AeadAlgorithm.A256GCM, crypto)
 * ```
 *
 * The caller says which algorithm the key is for, and a message that names another one is refused. A ciphertext that
 * travels on its own ("detached") is not supported.
 */
public class CoseEncrypt0 private constructor(private val message: CoseMessage) {
    /** The header parameters. The unprotected ones are not authenticated, and none is before [decrypt] has returned. */
    public val headers: CoseHeaders get() = message.headers

    /** The encoding, with CBOR tag 16 unless the reader knows what it gets. */
    public fun encode(isTagged: Boolean = true): ByteArray = message.encode(if (isTagged) TAG else null)

    /**
     * The plaintext, once the ciphertext, the protected headers and [externalAad] have been verified (RFC 9052 §5.3).
     *
     * @param key the shared key, of [AeadAlgorithm.keyLength] bytes. It stays the caller's.
     * @param externalAad what both sides know and the tag covers without being in the message (RFC 9052 §4.3).
     * @param contextIv the part of the nonce that both sides know, for a message with a Partial IV (RFC 9052 §3.1), of
     *   [AeadAlgorithm.nonceLength] bytes.
     * @throws CoseException when the message is not to be trusted, or the crypto backend fails.
     * @throws IllegalArgumentException when [key] or [contextIv] has another length.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun decrypt(
        key: ByteArray,
        algorithm: AeadAlgorithm,
        crypto: CryptoBackend,
        externalAad: ByteArray = ByteArray(0),
        contextIv: ByteArray? = null,
    ): ByteArray {
        requireLengths(key, algorithm, contextIv)
        headers.requireAlgorithm(algorithm.coseId)
        val ciphertext = message.content
            ?: throw CoseException(Reason.CONTENT, "A detached ciphertext is not supported")
        if (ciphertext.size < algorithm.tagLength) {
            throw CoseException(Reason.CONTENT, "The ciphertext is shorter than the tag of $algorithm")
        }
        val nonce = nonceOf(headers, algorithm, contextIv)
            ?: throw CoseException(Reason.CONTENT, "No nonce of ${algorithm.nonceLength} bytes for $algorithm")
        val aad = CoseStructures.encStructure(headers.encodeProtected(), externalAad)
        return callingBackend { withAead(algorithm, key, crypto) { it.decrypt(nonce, ciphertext, aad) } }
    }

    override fun toString(): String = "CoseEncrypt0($headers, ${message.content?.size ?: "detached"} bytes)"

    public companion object {
        /** The CBOR tag of COSE_Encrypt0 (RFC 9052 §2, Table 1). */
        public const val TAG: Long = 16

        /**
         * The shortest nonce that is chosen at random: with 12 bytes, 2^32 messages may share a key (RFC 9053 §4.1.1).
         */
        private const val MIN_RANDOM_NONCE = 12

        /**
         * Reads a message, tagged or not. Nothing in it is verified yet.
         *
         * @param understood the labels of the header parameters that the caller processes itself. A message that marks
         *   any other as critical is refused (RFC 9052 §3.1), a countersignature (label 7) included.
         * @throws CborException when [bytes] are no COSE_Encrypt0, or not in the encoding that kcoap reads: integers and
         *   lengths in their shortest form, no length left open, and in the headers no floating-point value and no
         *   integer beyond 2^63 - 1. RFC 9052 allows a sender all of these.
         * @throws CoseException when a critical header parameter is not understood.
         */
        @Throws(KcoapException::class)
        public fun decode(bytes: ByteArray, understood: Set<CborValue> = emptySet()): CoseEncrypt0 {
            val message = CoseMessage.decode(bytes, "COSE_Encrypt0", TAG, size = 3)
            message.headers.requireUnderstood(understood)
            return CoseEncrypt0(message)
        }

        /**
         * Encrypts [plaintext] with [key].
         *
         * **A nonce must never be used twice with one key**, which would give away both plaintexts and, with AES-GCM,
         * the means to forge messages. Without an IV or a Partial IV in [headers] the message gets a random IV. The
         * algorithms with a nonce of 7 bytes need one from the caller, such as a counter that survives a restart, since
         * random ones of that length repeat too soon.
         *
         * @param key the shared key, of [AeadAlgorithm.keyLength] random bytes. It stays the caller's.
         * @param headers further header parameters, such as a `kid`, an IV, or a Partial IV together with [contextIv].
         *   The algorithm is added to the protected ones, a random IV to the unprotected ones.
         * @param externalAad what the tag covers without being in the message (RFC 9052 §4.3).
         * @param contextIv the part of the nonce that both sides know, for a Partial IV (RFC 9052 §3.1).
         * @throws IllegalArgumentException when a key, nonce or plaintext has a length that [algorithm] does not take,
         *   or [headers] name another algorithm.
         * @throws CoseException when the crypto backend lacks the algorithm or fails.
         */
        @Throws(KcoapException::class, CancellationException::class)
        public suspend fun encrypt(
            plaintext: ByteArray,
            key: ByteArray,
            algorithm: AeadAlgorithm,
            crypto: CryptoBackend,
            headers: CoseHeaders = CoseHeaders(),
            externalAad: ByteArray = ByteArray(0),
            contextIv: ByteArray? = null,
        ): CoseEncrypt0 {
            requireLengths(key, algorithm, contextIv)
            require(plaintext.size <= algorithm.maxPlaintextLength) {
                "$algorithm encrypts at most ${algorithm.maxPlaintextLength} bytes, not ${plaintext.size}"
            }
            var complete = headers.withAlgorithm(algorithm.coseId)
            if (complete[CoseHeader.IV] == null && complete[CoseHeader.PARTIAL_IV] == null) {
                require(algorithm.nonceLength >= MIN_RANDOM_NONCE) {
                    "The nonces of $algorithm are too short to be random: give an IV or a Partial IV"
                }
                val iv = CborBytes(callingBackend { crypto.randomBytes(algorithm.nonceLength) })
                complete = CoseHeaders(
                    complete.protected, CborMap(complete.unprotected.entries + (CoseHeader.IV.toCbor() to iv)),
                )
            }
            val nonce = requireNotNull(nonceOf(complete, algorithm, contextIv)) {
                "$algorithm needs an IV of ${algorithm.nonceLength} bytes, or a Partial IV and the context IV"
            }
            val aad = CoseStructures.encStructure(complete.encodeProtected(), externalAad)
            val ciphertext = callingBackend {
                withAead(algorithm, key, crypto) { it.encrypt(nonce, plaintext, aad) }
            }
            return CoseEncrypt0(CoseMessage(complete, ciphertext, authenticator = null))
        }

        /** Runs [block] on a copy of [key], which the backend owns meanwhile, and wipes it afterwards. */
        private suspend inline fun <T> withAead(
            algorithm: AeadAlgorithm,
            key: ByteArray,
            crypto: CryptoBackend,
            block: (Aead) -> T,
        ): T {
            val copy = key.copyOf()
            return try {
                block(crypto.aead(algorithm, copy))
            } finally {
                copy.fill(0)
            }
        }

        private fun requireLengths(key: ByteArray, algorithm: AeadAlgorithm, contextIv: ByteArray?) {
            require(key.size == algorithm.keyLength) {
                "$algorithm needs a key of ${algorithm.keyLength} bytes, not ${key.size} (RFC 9053 §4)"
            }
            require(contextIv == null || contextIv.size == algorithm.nonceLength) {
                "The context IV of $algorithm has ${algorithm.nonceLength} bytes, not ${contextIv?.size}"
            }
        }

        /**
         * The IV, or the Partial IV padded with zeros on the left and combined with [contextIv] by XOR (RFC 9052 §3.1).
         * Null when the message has neither in the right length, or the context IV is missing.
         */
        private fun nonceOf(headers: CoseHeaders, algorithm: AeadAlgorithm, contextIv: ByteArray?): ByteArray? {
            headers.bytes(CoseHeader.IV)?.let { iv -> return iv.takeIf { it.size == algorithm.nonceLength } }
            val partial = headers.bytes(CoseHeader.PARTIAL_IV)
            if (partial == null || contextIv == null || partial.size > contextIv.size) return null
            val nonce = contextIv.copyOf()
            val offset = nonce.size - partial.size
            for (i in partial.indices) nonce[offset + i] = (nonce[offset + i].toInt() xor partial[i].toInt()).toByte()
            return nonce
        }
    }
}
