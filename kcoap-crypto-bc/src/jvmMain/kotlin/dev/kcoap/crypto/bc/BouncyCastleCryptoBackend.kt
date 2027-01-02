package dev.kcoap.crypto.bc

import dev.kcoap.common.wipe
import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KemAlgorithm
import dev.kcoap.crypto.KemEncapsulation
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.SoftwarePrivateKey
import java.util.concurrent.ConcurrentHashMap

/**
 * [CryptoBackend] with the post-quantum algorithms of the EDHOC PQ cipher suites (draft-ietf-lake-pqsuites):
 * ML-KEM-512/768/1024 (FIPS 203) for the ephemeral key exchange and ML-DSA-44/65/87 (FIPS 204) for signatures,
 * on Bouncy Castle's lightweight API. libedhoc's private suite -24 uses ML-KEM-512 and ML-DSA-44. JVM and
 * Android only.
 *
 * Everything else (hashes, HMAC, AEADs, ECDH, EdDSA, ECDSA, randomness) is delegated to [classical], except where
 * [classical] says that it lacks X25519, Ed25519 or ChaCha20/Poly1305, as `DefaultCryptoBackend` does on Android
 * (docs/platforms.md): those are Bouncy Castle's then, so EDHOC has its cipher suites 0 to 6 there too. The
 * randomness of every key and signature comes from `classical.randomBytes`, so a backend with fixed random bytes
 * replays NIST's known-answer vectors through this class.
 *
 * Encodings, chosen so keys move unchanged to and from other implementations such as libedhoc:
 *  - Public keys are the FIPS 203 encapsulation key `ek` and the FIPS 204 public key `pk`.
 *  - Generated private keys are [SoftwarePrivateKey]s holding the seed: the 64 bytes `d || z` of ML-KEM.KeyGen
 *    (FIPS 203 Algorithm 19) or the 32 bytes `ξ` of ML-DSA.KeyGen (FIPS 204 Algorithm 1). Seeds are small and
 *    determine the whole key; the expanded key is re-derived from the seed for every operation.
 *  - [importKeyPair] accepts the seed or the expanded FIPS encoding (`dk` of 768k + 96 bytes, `sk` of 2560, 4032
 *    or 4896 bytes), told apart by length, and keeps the private key in the encoding it was given.
 *
 * ML-DSA is pure ML-DSA (not HashML-DSA) with an empty context string, as COSE uses it (RFC 9964 §5).
 *
 * The `supports` members answer for ML-KEM and ML-DSA without probing, since Bouncy Castle always has them,
 * and ask [classical] about everything else (docs/adr/0001-crypto-capabilities.md). They ask it once per instance
 * about the three algorithms above.
 *
 * This module does not choose the classical backend: the application passes one, usually
 * `BouncyCastleCryptoBackend(DefaultCryptoBackend())` with kcoap-crypto-default, or its own (a secure element,
 * the Android KeyStore), in which case cryptography-kotlin is not needed at all.
 *
 * @param classical the backend for every algorithm that is not ML-KEM or ML-DSA, as far as it has them, and for
 *   randomness.
 * @param isSigningDeterministic whether ML-DSA signs with the deterministic variant (`rnd = {0}^32`, FIPS 204
 *   §3.4) instead of the default hedged one. Deterministic signatures are reproducible, which known-answer
 *   tests need; hedged ones resist fault and side-channel attacks better.
 */
public class BouncyCastleCryptoBackend(
    private val classical: CryptoBackend,
    private val isSigningDeterministic: Boolean = false,
) : CryptoBackend by classical {

    /** Whether [classical] lacks an algorithm of [ClassicalGaps], which it is asked once: the answer does not change. */
    private val gaps = ConcurrentHashMap<Any, Boolean>()

    private suspend inline fun isGap(algorithm: Any, isInClassical: () -> Boolean): Boolean =
        algorithm in ClassicalGaps.algorithms && (gaps[algorithm] ?: !isInClassical().also { gaps[algorithm] = !it })

    private suspend fun isGap(type: KeyType): Boolean = isGap(type) { classical.supports(type) }
    private suspend fun isGap(algorithm: SignatureAlgorithm): Boolean =
        isGap(algorithm) { classical.supports(algorithm) }
    private suspend fun isGap(algorithm: AeadAlgorithm): Boolean = isGap(algorithm) { classical.supports(algorithm) }

    /** True for the ML-KEM and ML-DSA key types, X25519 and Ed25519; [classical]'s answer for the others. */
    override suspend fun supports(type: KeyType): Boolean =
        MlKem.of(type) != null || MlDsa.of(type) != null || type in ClassicalGaps.algorithms || classical.supports(type)

    /** True for ML-DSA-44/65/87 and EdDSA; [classical]'s answer for the others. */
    override suspend fun supports(algorithm: SignatureAlgorithm): Boolean =
        MlDsa.of(algorithm) != null || algorithm in ClassicalGaps.algorithms || classical.supports(algorithm)

    /** True for ChaCha20/Poly1305; [classical]'s answer for the others. */
    override suspend fun supports(algorithm: AeadAlgorithm): Boolean =
        algorithm in ClassicalGaps.algorithms || classical.supports(algorithm)

    /** [classical]'s, or Bouncy Castle's ChaCha20/Poly1305 (RFC 8439 §2.8) where that has none. */
    override suspend fun aead(algorithm: AeadAlgorithm, key: ByteArray): Aead =
        if (isGap(algorithm)) ClassicalGaps.ChaCha20Poly1305Aead(key) else classical.aead(algorithm, key)

    /** True for ML-KEM-512/768/1024; [classical]'s answer for any other KEM. */
    override suspend fun supports(algorithm: KemAlgorithm): Boolean =
        MlKem.of(algorithm) != null || classical.supports(algorithm)

    /**
     * ML-KEM.KeyGen (FIPS 203 Algorithm 19) or ML-DSA.KeyGen (FIPS 204 Algorithm 1), with the seed as private key;
     * X25519 (RFC 7748 §6.1) and Ed25519 (RFC 8032 §5.1.5) where [classical] lacks them.
     */
    override suspend fun generateKeyPair(type: KeyType): KeyPair {
        MlKem.of(type)?.let { kem -> return withRandomBytes(kem.seedLength) { seed -> kem.generateKeyPair(seed) } }
        MlDsa.of(type)?.let { dsa -> return withRandomBytes(dsa.seedLength) { seed -> dsa.generateKeyPair(seed) } }
        if (isGap(type)) {
            return withRandomBytes(type.publicKeyLength) { raw ->
                val publicKey = ClassicalGaps.publicKeyOf(type, raw)
                KeyPair(publicKey, SoftwarePrivateKey(type, raw, publicKey))
            }
        }
        return classical.generateKeyPair(type)
    }

    /**
     * For ML-KEM and ML-DSA, [privateKey] is either the seed or the expanded FIPS encoding (see the class
     * documentation), and must belong to [publicKey].
     *
     * @throws IllegalArgumentException for a wrong length, an encapsulation key that fails the modulus check
     *   (FIPS 203 §7.2), a decapsulation key that fails the hash check (FIPS 203 §7.3), or a private key that
     *   does not belong to [publicKey].
     */
    override suspend fun importKeyPair(type: KeyType, privateKey: ByteArray, publicKey: ByteArray): KeyPair {
        MlKem.of(type)?.let { kem -> return kem.importKeyPair(privateKey, publicKey) }
        MlDsa.of(type)?.let { dsa -> return dsa.importKeyPair(privateKey, publicKey) }
        if (!isGap(type)) return classical.importKeyPair(type, privateKey, publicKey)
        // The checks of the interface, and then the one that needs the curve.
        val pair = super.importKeyPair(type, privateKey, publicKey)
        if (!ClassicalGaps.publicKeyOf(type, privateKey).contentEquals(publicKey)) {
            pair.privateKey.destroy()
            throw IllegalArgumentException("The $type private key does not belong to the public key")
        }
        return pair
    }

    /** [classical]'s, or X25519 (RFC 7748 §5) where that has none; a public key of low order is refused (§6.1). */
    override suspend fun keyAgreement(privateKey: PrivateKey, peerPublicKey: ByteArray): ByteArray {
        if (privateKey.type != KeyType.X25519 || !isGap(privateKey.type)) {
            return classical.keyAgreement(privateKey, peerPublicKey)
        }
        return privateKey.withMaterial { raw -> ClassicalGaps.x25519(raw, peerPublicKey) }
    }

    /**
     * ML-DSA.Sign (FIPS 204 Algorithm 2), hedged unless the backend was built with [isSigningDeterministic], or
     * Ed25519 (RFC 8032 §5.1.6) where [classical] lacks it.
     */
    override suspend fun sign(algorithm: SignatureAlgorithm, privateKey: PrivateKey, data: ByteArray): ByteArray {
        val dsa = MlDsa.of(algorithm)
        if (dsa == null && !isGap(algorithm)) return classical.sign(algorithm, privateKey, data)
        require(privateKey.type == algorithm.keyType) {
            "$algorithm needs a ${algorithm.keyType} key, got ${privateKey.type}"
        }
        if (dsa == null) return privateKey.withMaterial { raw -> ClassicalGaps.signEd25519(raw, data) }
        return privateKey.withMaterial { material ->
            if (isSigningDeterministic) {
                dsa.sign(material, data, rnd = null)
            } else {
                withRandomBytes(MlDsa.RND_LENGTH) { rnd -> dsa.sign(material, data, rnd) }
            }
        }
    }

    /**
     * ML-DSA.Verify (FIPS 204 Algorithm 3), or Ed25519's (RFC 8032 §5.1.7) where [classical] lacks it. Returns false
     * for a wrong or malformed signature.
     *
     * @throws IllegalArgumentException when [publicKey] does not have the length of the algorithm's key type.
     */
    override suspend fun verify(
        algorithm: SignatureAlgorithm,
        publicKey: ByteArray,
        data: ByteArray,
        signature: ByteArray,
    ): Boolean {
        MlDsa.of(algorithm)?.let { dsa -> return dsa.verify(publicKey, data, signature) }
        if (isGap(algorithm)) return ClassicalGaps.verifyEd25519(publicKey, data, signature)
        return classical.verify(algorithm, publicKey, data, signature)
    }

    /**
     * ML-KEM.Encaps (FIPS 203 Algorithm 20).
     *
     * @throws IllegalArgumentException when [publicKey] fails the type or modulus check (FIPS 203 §7.2).
     */
    override suspend fun encapsulate(algorithm: KemAlgorithm, publicKey: ByteArray): KemEncapsulation {
        val kem = MlKem.of(algorithm) ?: return classical.encapsulate(algorithm, publicKey)
        return withRandomBytes(MlKem.MESSAGE_LENGTH) { m -> kem.encapsulate(publicKey, m) }
    }

    /**
     * ML-KEM.Decaps (FIPS 203 Algorithm 21). A ciphertext that was tampered with yields a different, pseudorandom
     * secret rather than an error (implicit rejection), so the failure surfaces when the derived keys are used.
     *
     * @throws IllegalArgumentException when [ciphertext] has the wrong length or the key fails the checks of
     *   FIPS 203 §7.3.
     */
    override suspend fun decapsulate(privateKey: PrivateKey, ciphertext: ByteArray): ByteArray {
        val kem = MlKem.of(privateKey.type) ?: return classical.decapsulate(privateKey, ciphertext)
        return privateKey.withMaterial { material -> kem.decapsulate(material, ciphertext) }
    }

    /**
     * Draws [size] bytes from [classical] for [block] and wipes them afterwards. A random source that returns
     * fewer or more bytes than asked is broken, and no key or signature may come from it.
     */
    private suspend inline fun <T> withRandomBytes(size: Int, block: (ByteArray) -> T): T {
        val bytes = classical.randomBytes(size)
        try {
            check(bytes.size == size) { "The random source returned ${bytes.size} bytes instead of $size" }
            return block(bytes)
        } finally {
            bytes.wipe()
        }
    }

    /** Runs [block] on a copy of the raw key and wipes the copy afterwards. */
    private inline fun <T> PrivateKey.withMaterial(block: (ByteArray) -> T): T {
        val software = this as? SoftwarePrivateKey
            ?: throw IllegalArgumentException("${this::class.simpleName} was not created by a software backend")
        val material = software.encoded()
        try {
            return block(material)
        } finally {
            material.wipe()
        }
    }
}
