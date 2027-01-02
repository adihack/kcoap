package dev.kcoap.crypto.keystore

import dev.kcoap.common.KcoapException
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.SignatureAlgorithm
import kotlin.coroutines.cancellation.CancellationException

/**
 * A private key that stays in a key store, which computes with it: this is the reference to the key, and
 * [KeyStoreCryptoBackend] hands it the operations that need the key. The platforms' stores have a subclass each:
 *
 * | Where | Subclass | Stores |
 * |---|---|---|
 * | JVM, Android | `JcaPrivateKey` | Android KeyStore, PKCS#11 tokens, any other JCA provider |
 * | iOS, macOS | `SecKeyPrivateKey` | Secure Enclave, Keychain |
 * | Browsers, Node.js | `WebCryptoPrivateKey` | a WebCrypto key that is not extractable |
 *
 * For any other store, such as a secure element behind a serial line or a signing service, extend this class and
 * override what the store does with its key.
 *
 * [destroy] does nothing, unless a subclass says otherwise: the key stays in its store, where the application deletes it.
 *
 * **Failures.** A store fails for reasons of its own: the user did not unlock it, the token was pulled out. An
 * implementation reports them with [StoredKeyException], and never with `UnsupportedAlgorithmException`, which says that
 * the backend lacks an algorithm altogether.
 */
public abstract class StoredPrivateKey protected constructor(type: KeyType) : PrivateKey(type) {
    /**
     * A signature over [data], in the encoding of [dev.kcoap.crypto.CryptoBackend.sign]: raw `r || s` for ECDSA, which
     * [dev.kcoap.crypto.EcdsaSignatureCodec] makes of the DER that most stores return. [algorithm] is one for keys of this
     * [type]; the backend has checked it.
     *
     * @throws StoredKeyException when the store does not sign.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public open suspend fun sign(algorithm: SignatureAlgorithm, data: ByteArray): ByteArray =
        throw StoredKeyException("The store does not sign with $this")

    /**
     * The Diffie-Hellman secret of this key and [peerPublicKey], as [dev.kcoap.crypto.CryptoBackend.keyAgreement] has it.
     * The backend has checked the peer's key before, an uncompressed point on the curve for P-256 and P-384, and looks at
     * the secret afterwards: a store only computes.
     *
     * Only EDHOC's static Diffie-Hellman methods (1, 2 and 3) need it from a long-term key. Method 0 needs [sign] alone.
     *
     * @throws StoredKeyException when the store does not agree.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public open suspend fun keyAgreement(peerPublicKey: ByteArray): ByteArray =
        throw StoredKeyException("The store does not agree on secrets with $this")

    override fun toString(): String = "${this::class.simpleName ?: "StoredPrivateKey"}($type)"
}
