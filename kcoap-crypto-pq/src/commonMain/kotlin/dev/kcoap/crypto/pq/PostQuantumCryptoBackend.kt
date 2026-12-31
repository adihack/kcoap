package dev.kcoap.crypto.pq

import dev.kcoap.common.wipe
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KemAlgorithm
import dev.kcoap.crypto.KemEncapsulation
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.SoftwarePrivateKey

/**
 * [CryptoBackend] with ML-KEM-512/768/1024 (FIPS 203) in common Kotlin, so on every target. Everything else, the
 * randomness included, is [classical]'s:
 *
 * ```
 * val crypto = PostQuantumCryptoBackend(classical = DefaultCryptoBackend())
 * ```
 *
 * **What it cannot promise.** The code has no branch, no array index and no division that depends on a secret.
 * Whether the machine code has none either is up to the compiler of each platform, and copies of a secret that a garbage
 * collector or the stack made are not wiped. Nobody outside kcoap has audited it. On the JVM and Android,
 * `BouncyCastleCryptoBackend` of kcoap-crypto-bc is the faster and more widely used choice.
 *
 * Encodings, the same as those of kcoap-crypto-bc, so that keys move unchanged between the two and to and from other
 * implementations:
 *  - Public keys are the FIPS 203 encapsulation key `ek`.
 *  - Generated private keys are [SoftwarePrivateKey]s holding the seed: the 64 bytes `d || z` of ML-KEM.KeyGen
 *    (FIPS 203 Algorithm 19), which every operation expands again.
 *  - [importKeyPair] accepts the seed or the expanded FIPS encoding (`dk` of 768k + 96 bytes), told apart by length,
 *    and keeps the private key in the encoding it was given.
 *
 * An operation computes without suspending, once it has its random bytes: in a browser it blocks the thread for the
 * milliseconds it takes. The backend has no state, so it may serve any number of threads.
 *
 * @param classical the backend for every algorithm that is not ML-KEM, and for the randomness of all of them:
 *   keys and shared secrets are as unpredictable as its [randomBytes].
 */
public class PostQuantumCryptoBackend(private val classical: CryptoBackend) : CryptoBackend by classical {
    /** True for the ML-KEM key types; [classical]'s answer for the others. */
    override suspend fun supports(type: KeyType): Boolean =
        MlKem.of(type) != null || classical.supports(type)

    /** True for ML-KEM-512/768/1024; [classical]'s answer for any other KEM. */
    override suspend fun supports(algorithm: KemAlgorithm): Boolean =
        MlKem.of(algorithm) != null || classical.supports(algorithm)

    /** ML-KEM.KeyGen (FIPS 203 Algorithm 19), with the seed as private key. */
    override suspend fun generateKeyPair(type: KeyType): KeyPair {
        val kem = MlKem.of(type) ?: return classical.generateKeyPair(type)
        return withRandomBytes(checkNotNull(type.seedLength)) { seed -> kem.generateKeyPair(seed) }
    }

    /**
     * For ML-KEM, [privateKey] is either the seed or the expanded FIPS encoding (see the class
     * documentation), and must belong to [publicKey]. An expanded key is checked in all its parts, which FIPS 203 §7.1
     * leaves to the owner: a damaged one is refused here instead of failing later at a peer. Only `z`
     * is a random value that nothing else depends on, so a mistake in it cannot be seen.
     *
     * @throws IllegalArgumentException for a wrong length, an encapsulation key that fails the modulus check
     *   (FIPS 203 §7.2), a decapsulation key that fails the hash check (FIPS 203 §7.3), or a private key that does not
     *   belong to [publicKey] or whose parts do not belong together.
     */
    override suspend fun importKeyPair(type: KeyType, privateKey: ByteArray, publicKey: ByteArray): KeyPair {
        val kem = MlKem.of(type) ?: return classical.importKeyPair(type, privateKey, publicKey)
        return kem.importKeyPair(privateKey, publicKey)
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
     * fewer or more bytes than asked is broken, and no key or secret may come from it.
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
