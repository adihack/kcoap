package dev.kcoap.crypto.pq

import dev.kcoap.common.wipe
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KemAlgorithm
import dev.kcoap.crypto.KemEncapsulation
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.SoftwarePrivateKey

/**
 * [CryptoBackend] with the post-quantum algorithms of the EDHOC PQ cipher suites (draft-ietf-lake-pqsuites) in common
 * Kotlin, so on every target: ML-KEM-512/768/1024 (FIPS 203) for the ephemeral key exchange and ML-DSA-44/65/87
 * (FIPS 204) for signatures. Everything else, the randomness included, is [classical]'s:
 *
 * ```
 * val crypto = PostQuantumCryptoBackend(classical = DefaultCryptoBackend())
 * ```
 *
 * **What it cannot promise.** The code has no branch, no array index and no division that depends on a secret, but for
 * two exceptions the README explains. Whether the machine code has none either is up to the compiler of each platform,
 * and copies of a secret that a garbage collector or the stack made are not wiped. Nobody outside kcoap has audited it.
 * On the JVM and Android, `BouncyCastleCryptoBackend` of kcoap-crypto-bc is the faster and more widely used choice.
 * Do not put one around the other: the outer one answers for ML-KEM and ML-DSA.
 *
 * Encodings, the same as those of kcoap-crypto-bc, so that keys move unchanged between the two and to and from other
 * implementations:
 *  - Public keys are the FIPS 203 encapsulation key `ek` and the FIPS 204 public key `pk`.
 *  - Generated private keys are [SoftwarePrivateKey]s holding the seed: the 64 bytes `d || z` of ML-KEM.KeyGen
 *    (FIPS 203 Algorithm 19) or the 32 bytes `ξ` of ML-DSA.KeyGen (FIPS 204 Algorithm 1), which every operation expands
 *    again.
 *  - [importKeyPair] accepts the seed or the expanded FIPS encoding (`dk` of 768k + 96 bytes, `sk` of 2560, 4032 or
 *    4896 bytes), told apart by length, and keeps the private key in the encoding it was given.
 *
 * ML-DSA is pure ML-DSA (not HashML-DSA) with an empty context string, as COSE uses it (RFC 9964 §5), and always hedged
 * with fresh randomness (FIPS 204 §3.4).
 *
 * An operation computes without suspending, once it has its random bytes: in a browser it blocks the thread for the
 * milliseconds it takes. The backend has no state, so it may serve any number of threads.
 *
 * @param classical the backend for every algorithm that is not ML-KEM or ML-DSA, and for the randomness of all of them:
 *   keys and shared secrets are as unpredictable as its [randomBytes].
 */
public class PostQuantumCryptoBackend(private val classical: CryptoBackend) : CryptoBackend by classical {
    /** True for the ML-KEM and ML-DSA key types; [classical]'s answer for the others. */
    override suspend fun supports(type: KeyType): Boolean =
        MlKem.of(type) != null || MlDsa.of(type) != null || classical.supports(type)

    /** True for ML-DSA-44/65/87; [classical]'s answer for the others. */
    override suspend fun supports(algorithm: SignatureAlgorithm): Boolean =
        MlDsa.of(algorithm) != null || classical.supports(algorithm)

    /** True for ML-KEM-512/768/1024; [classical]'s answer for any other KEM. */
    override suspend fun supports(algorithm: KemAlgorithm): Boolean =
        MlKem.of(algorithm) != null || classical.supports(algorithm)

    /** ML-KEM.KeyGen (FIPS 203 Algorithm 19) or ML-DSA.KeyGen (FIPS 204 Algorithm 1), with the seed as private key. */
    override suspend fun generateKeyPair(type: KeyType): KeyPair {
        val seedLength = type.seedLength
        MlKem.of(type)?.let { kem -> return withRandomBytes(checkNotNull(seedLength)) { kem.generateKeyPair(it) } }
        MlDsa.of(type)?.let { dsa -> return withRandomBytes(checkNotNull(seedLength)) { dsa.generateKeyPair(it) } }
        return classical.generateKeyPair(type)
    }

    /**
     * For ML-KEM and ML-DSA, [privateKey] is either the seed or the expanded FIPS encoding (see the class
     * documentation), and must belong to [publicKey]. An expanded key is checked in all its parts, which FIPS 203 §7.1
     * leaves to the owner: a damaged one is refused here instead of failing later at a peer. Only a mistake in `z` of
     * ML-KEM or `K` of ML-DSA cannot be seen: they are random values that nothing else depends on.
     *
     * @throws IllegalArgumentException for a wrong length, an encapsulation key that fails the modulus check
     *   (FIPS 203 §7.2), a decapsulation key that fails the hash check (FIPS 203 §7.3), or a private key that does not
     *   belong to [publicKey] or whose parts do not belong together.
     */
    override suspend fun importKeyPair(type: KeyType, privateKey: ByteArray, publicKey: ByteArray): KeyPair {
        MlKem.of(type)?.let { kem -> return kem.importKeyPair(privateKey, publicKey) }
        MlDsa.of(type)?.let { dsa -> return dsa.importKeyPair(privateKey, publicKey) }
        return classical.importKeyPair(type, privateKey, publicKey)
    }

    /**
     * ML-DSA.Sign (FIPS 204 Algorithm 2), hedged.
     *
     * @throws IllegalArgumentException when [privateKey] is of another type or backend, or is damaged.
     */
    override suspend fun sign(algorithm: SignatureAlgorithm, privateKey: PrivateKey, data: ByteArray): ByteArray {
        val dsa = MlDsa.of(algorithm) ?: return classical.sign(algorithm, privateKey, data)
        require(privateKey.type == algorithm.keyType) {
            "$algorithm needs a ${algorithm.keyType} key, got ${privateKey.type}"
        }
        return privateKey.withMaterial { material ->
            withRandomBytes(MlDsa.RND_LENGTH) { rnd -> dsa.sign(material, data, rnd) }
        }
    }

    /**
     * ML-DSA.Verify (FIPS 204 Algorithm 3). Returns false for a wrong or malformed signature.
     *
     * @throws IllegalArgumentException when [publicKey] does not have the length of the algorithm's key type.
     */
    override suspend fun verify(
        algorithm: SignatureAlgorithm,
        publicKey: ByteArray,
        data: ByteArray,
        signature: ByteArray,
    ): Boolean {
        val dsa = MlDsa.of(algorithm) ?: return classical.verify(algorithm, publicKey, data, signature)
        return dsa.verify(publicKey, data, signature)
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
     * fewer or more bytes than asked is broken, and no key, secret or signature may come from it.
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
