package dev.kcoap.crypto.bc

import dev.kcoap.common.wipe
import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.AeadAuthenticationException
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.math.ec.rfc7748.X25519
import org.bouncycastle.math.ec.rfc8032.Ed25519

/**
 * The classical algorithms that Android's providers lack, on Bouncy Castle's lightweight API: with the P-256 and AES of
 * every platform they make up the cipher suites 0 to 6 of EDHOC (RFC 9528 §3.6).
 */
internal object ClassicalGaps {
    /** The questions of `CryptoBackend.supports` that this object can answer with yes. */
    val algorithms: Set<Any> =
        setOf(KeyType.X25519, KeyType.ED25519, SignatureAlgorithm.EDDSA, AeadAlgorithm.CHACHA20_POLY1305)

    /** The public key of a 32-byte [privateKey]: RFC 7748 §6.1 for X25519, RFC 8032 §5.1.5 for Ed25519. */
    fun publicKeyOf(type: KeyType, privateKey: ByteArray): ByteArray {
        val publicKey = ByteArray(type.publicKeyLength)
        if (type == KeyType.X25519) {
            X25519.generatePublicKey(privateKey, 0, publicKey, 0)
        } else {
            Ed25519.generatePublicKey(privateKey, 0, publicKey, 0)
        }
        return publicKey
    }

    /**
     * The X25519 function (RFC 7748 §5).
     *
     * @throws IllegalArgumentException when [peerPublicKey] is no 32 bytes long, or has a low order and so leads to
     *   zeros whatever the private key is (§6.1).
     */
    fun x25519(privateKey: ByteArray, peerPublicKey: ByteArray): ByteArray {
        requirePublicKeyLength(KeyType.X25519, peerPublicKey)
        val secret = ByteArray(X25519.SCALAR_SIZE)
        require(X25519.calculateAgreement(privateKey, 0, peerPublicKey, 0, secret, 0)) {
            "The X25519 public key has a low order"
        }
        return secret
    }

    /** Ed25519.Sign (RFC 8032 §5.1.6). */
    fun signEd25519(privateKey: ByteArray, data: ByteArray): ByteArray =
        ByteArray(Ed25519.SIGNATURE_SIZE).also { Ed25519.sign(privateKey, 0, data, 0, data.size, it, 0) }

    /** Ed25519.Verify (RFC 8032 §5.1.7); a key that encodes no point verifies nothing. */
    fun verifyEd25519(publicKey: ByteArray, data: ByteArray, signature: ByteArray): Boolean {
        requirePublicKeyLength(KeyType.ED25519, publicKey)
        return signature.size == Ed25519.SIGNATURE_SIZE &&
            Ed25519.verify(signature, 0, publicKey, 0, data, 0, data.size)
    }

    private fun requirePublicKeyLength(type: KeyType, publicKey: ByteArray) =
        require(publicKey.size == type.publicKeyLength) {
            "$type public key must be ${type.publicKeyLength} bytes, got ${publicKey.size}"
        }

    /** AEAD_CHACHA20_POLY1305 (RFC 8439 §2.8) under [key], which it keeps. */
    class ChaCha20Poly1305Aead(private val key: ByteArray) : Aead {
        init {
            require(key.size == ALGORITHM.keyLength) {
                "$ALGORITHM needs a ${ALGORITHM.keyLength}-byte key, got ${key.size}"
            }
        }

        override val tagLength: Int get() = ALGORITHM.tagLength
        override val nonceLength: Int get() = ALGORITHM.nonceLength

        override suspend fun encrypt(nonce: ByteArray, plaintext: ByteArray, associatedData: ByteArray): ByteArray =
            run(isEncrypting = true, nonce, plaintext, associatedData)

        override suspend fun decrypt(nonce: ByteArray, ciphertext: ByteArray, associatedData: ByteArray): ByteArray {
            if (ciphertext.size < tagLength) throw AeadAuthenticationException()
            return run(isEncrypting = false, nonce, ciphertext, associatedData)
        }

        /** With a cipher of its own for each message, since Bouncy Castle's keeps the state of one. */
        private fun run(
            isEncrypting: Boolean,
            nonce: ByteArray,
            input: ByteArray,
            associatedData: ByteArray,
        ): ByteArray {
            require(nonce.size == nonceLength) { "Nonce must be $nonceLength bytes, got ${nonce.size}" }
            val cipher = ChaCha20Poly1305()
            cipher.init(isEncrypting, AEADParameters(KeyParameter(key), tagLength * 8, nonce, associatedData))
            val output = ByteArray(cipher.getOutputSize(input.size))
            try {
                val length = cipher.processBytes(input, 0, input.size, output, 0)
                cipher.doFinal(output, length)
            } catch (e: InvalidCipherTextException) {
                // It has decrypted most of the message before it saw the tag.
                output.wipe()
                throw AeadAuthenticationException(e)
            }
            return output
        }

        private companion object {
            val ALGORITHM = AeadAlgorithm.CHACHA20_POLY1305
        }
    }
}
