package dev.kcoap.crypto.keystore

import dev.kcoap.common.KcoapException
import dev.kcoap.common.hexToBytes
import dev.kcoap.crypto.EcdsaSignatureCodec
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.x509.SubjectPublicKeyInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.security.KeyFactory
import java.security.KeyStore
import java.security.NoSuchAlgorithmException
import java.security.Provider
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement
import kotlin.coroutines.cancellation.CancellationException

/**
 * A private key behind the Java Cryptography Architecture, which is how the JVM and Android reach their key stores: the
 * Android KeyStore, a PKCS#11 token through `SunPKCS11`, a cloud provider's key service. [load] reads one from a
 * [KeyStore]:
 *
 * ```
 * // Android
 * val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
 * val keys = JcaPrivateKey.load(store, "device")
 *
 * // A PKCS#11 token
 * val provider = Security.getProvider("SunPKCS11").configure("/etc/kcoap/token.cfg")
 * val store = KeyStore.getInstance("PKCS11", provider).apply { load(null, pin) }
 * val keys = JcaPrivateKey.load(store, "gateway")
 * ```
 *
 * Generating the key is the application's: what may unlock it and whether it may be backed up are its decisions. It needs
 * the digest of its algorithm (`KeyProperties.DIGEST_SHA256` for ES256) and the purpose `PURPOSE_SIGN` on Android, or
 * `PURPOSE_AGREE_KEY`, from API level 31 on, for static Diffie-Hellman.
 *
 * ES256, ES384, Ed25519 and ML-DSA sign, and P-256, P-384, X25519 and X448 agree, as far as the provider has them. A call
 * blocks a thread of [Dispatchers.IO] for as long as the store takes.
 *
 * @param type the kind of key that [key] is.
 * @property key the handle of the provider.
 * @param provider where to look for the operations first. Without it, and for what it does not have, JCA takes the first
 *   installed provider that accepts [key]. A provider that is not installed, as that of a token often is, must be given.
 */
public class JcaPrivateKey(
    type: KeyType,
    public val key: java.security.PrivateKey,
    private val provider: Provider? = null,
) : StoredPrivateKey(type) {

    override suspend fun sign(algorithm: SignatureAlgorithm, data: ByteArray): ByteArray = ask("sign with $algorithm") {
        val name = when (algorithm) {
            SignatureAlgorithm.ES256 -> "SHA256withECDSA"
            SignatureAlgorithm.ES384 -> "SHA384withECDSA"
            SignatureAlgorithm.EDDSA -> "Ed25519"
            SignatureAlgorithm.ML_DSA_44 -> "ML-DSA-44"
            SignatureAlgorithm.ML_DSA_65 -> "ML-DSA-65"
            SignatureAlgorithm.ML_DSA_87 -> "ML-DSA-87"
        }
        val signer = givenFirst { Signature.getInstance(name, it) } ?: Signature.getInstance(name)
        signer.initSign(key)
        signer.update(data)
        val signature = signer.sign()
        when (algorithm) {
            SignatureAlgorithm.ES256, SignatureAlgorithm.ES384 ->
                EcdsaSignatureCodec.fromDer(algorithm, signature)
                    ?: throw StoredKeyException("$this signed, but not in DER")
            else -> signature
        }
    }

    override suspend fun keyAgreement(peerPublicKey: ByteArray): ByteArray = ask("agree on a secret") {
        val curve = checkNotNull(CURVES[type]) { "$type keys agree on no secret" }
        val peer = KeyFactory.getInstance(curve.keyFactory)
            .generatePublic(X509EncodedKeySpec(curve.publicKeyPrefix.hexToBytes() + peerPublicKey))
        val name = curve.agreement
        val agreement = givenFirst { KeyAgreement.getInstance(name, it) } ?: KeyAgreement.getInstance(name)
        agreement.init(key)
        agreement.doPhase(peer, true)
        agreement.generateSecret()
    }

    /**
     * What the given provider makes, or null when it does not have it: the provider of the Android KeyStore agrees on
     * secrets, but leaves signatures to another one. Asking is the only way, since Android's provider BC lists signatures
     * that it then refuses to make.
     */
    private inline fun <T> givenFirst(make: (Provider) -> T): T? = try {
        provider?.let(make)
    } catch (_: NoSuchAlgorithmException) {
        null
    }

    /** What a curve is called in JCA, and what comes before its raw public key in a SubjectPublicKeyInfo. */
    private class Curve(val keyFactory: String, val agreement: String, val publicKeyPrefix: String)

    public companion object {
        // RFC 5480 §2.1.1.1 and RFC 8410 §4: the algorithm, the curve, and the head of the BIT STRING.
        private val CURVES = mapOf(
            KeyType.P256 to Curve("EC", "ECDH", "3059301306072a8648ce3d020106082a8648ce3d030107034200"),
            KeyType.P384 to Curve("EC", "ECDH", "3076301006072a8648ce3d020106052b81040022036200"),
            KeyType.X25519 to Curve("XDH", "XDH", "302a300506032b656e032100"),
            KeyType.X448 to Curve("XDH", "XDH", "3042300506032b656f033900"),
        )

        /**
         * The private key under [alias] in [store], which is loaded, and the public key of its certificate: the raw public key
         * is what a credential needs, and [KeyPair.privateKey] is a [JcaPrivateKey]. The certificate may be a placeholder that
         * only holds the public key, as the one that the Android KeyStore makes by itself.
         *
         * @param password for stores that protect each key with one. The Android KeyStore and tokens do not.
         * @throws StoredKeyException when [store] has no private key with a certificate there, does not give it out, or the key
         *   is of a kind that kcoap does not know, such as RSA.
         */
        @Throws(KcoapException::class, CancellationException::class)
        public suspend fun load(store: KeyStore, alias: String, password: CharArray? = null): KeyPair =
            ask("read the key $alias") {
                val key = store.getKey(alias, password) as? java.security.PrivateKey
                    ?: throw StoredKeyException("The key store has no private key $alias")
                val certificate = store.getCertificate(alias)
                    ?: throw StoredKeyException("The key store has no certificate, and so no public key, for $alias")
                of(key, certificate.publicKey, store.provider)
            }

        /**
         * The key pair of two JCA handles, such as those that a `KeyPairGenerator` returned. [provider] is that of the
         * constructor.
         *
         * @throws dev.kcoap.crypto.x509.CertificateFormatException when [publicKey] is of a kind that kcoap does not know.
         */
        @Throws(KcoapException::class)
        public fun of(privateKey: java.security.PrivateKey, publicKey: PublicKey, provider: Provider? = null): KeyPair {
            val decoded = SubjectPublicKeyInfo.decode(publicKey.encoded)
            return KeyPair(decoded.publicKey, JcaPrivateKey(decoded.keyType, privateKey, provider))
        }

        /** Runs [block], which blocks; what the store or its provider throws is the cause of a [StoredKeyException]. */
        private suspend fun <T> ask(what: String, block: () -> T): T {
            // Thrown out here and not in there: where assertions are on, coroutines copy an exception that leaves
            // withContext, and the cause would be one of ours instead of the platform's.
            val result = withContext(Dispatchers.IO) { runCatching(block) }
            return result.getOrElse { failure ->
                throw when (failure) {
                    is StoredKeyException, is Error -> failure
                    else -> StoredKeyException("The key store did not $what: $failure", failure)
                }
            }
        }
    }
}
