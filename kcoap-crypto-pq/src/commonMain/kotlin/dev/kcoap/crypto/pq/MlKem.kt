package dev.kcoap.crypto.pq

import dev.kcoap.common.constantTimeEquals
import dev.kcoap.crypto.KeccakSponge
import dev.kcoap.crypto.KemAlgorithm
import dev.kcoap.crypto.KemEncapsulation
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SoftwarePrivateKey

/**
 * ML-KEM (FIPS 203) with its parameter sets (§8, Table 2). The names in the code are those of the standard.
 *
 * Every function here is deterministic: the caller draws the randomness FIPS 203 asks for (`d || z` for key generation,
 * `m` for encapsulation) and passes it in, which is what lets NIST's vectors replay through the public backend.
 * It takes its buffers from [Secrets] of its own, or from those a test passes in to look at them afterwards.
 *
 * Private keys come in the two encodings of [KeyType], told apart by their length:
 *  - the 64-byte seed `d || z` of ML-KEM.KeyGen (Algorithm 19), which is expanded on every use;
 *  - the expanded decapsulation key `dk = dk_PKE || ek || H(ek) || z` of Algorithm 16.
 *
 * @param k the rank: of the matrix Â, and of the vectors s and e.
 * @param eta1 how far the coefficients of s, e and y are from zero at most; for e1 and e2 that is 2 in every set.
 * @param du the bits of a coefficient of u in the ciphertext.
 * @param dv the bits of a coefficient of v in the ciphertext.
 */
internal enum class MlKem(
    val algorithm: KemAlgorithm,
    private val k: Int,
    private val eta1: Int,
    private val du: Int,
    private val dv: Int,
) {
    ML_KEM_512(KemAlgorithm.ML_KEM_512, k = 2, eta1 = 3, du = 10, dv = 4),
    ML_KEM_768(KemAlgorithm.ML_KEM_768, k = 3, eta1 = 2, du = 10, dv = 4),
    ML_KEM_1024(KemAlgorithm.ML_KEM_1024, k = 4, eta1 = 2, du = 11, dv = 5),
    ;

    val keyType: KeyType get() = algorithm.keyType

    /** The bytes of a vector of [k] polynomials in ByteEncode_12: `dk_PKE`, and `ek` without ρ. */
    private val vectorLength = 384 * k
    private val ekLength = vectorLength + 32
    private val dkLength = vectorLength + ekLength + 64

    /** ML-KEM.KeyGen (Algorithm 19) for an already drawn [seed] `d || z`, which becomes the private key. */
    fun generateKeyPair(seed: ByteArray, secrets: Secrets = Secrets()): KeyPair = withSecrets(secrets) {
        val dk = expand(seed, secrets)
        KeyPair(encapsulationKeyIn(dk), SoftwarePrivateKey(keyType, seed))
    }

    /**
     * Wraps a seed or an expanded key with its encapsulation key, after the checks of §7.2 and §7.3 and one that both
     * belong together. For the expanded key that is not the pair-wise test of §7.1, which needs randomness and may miss
     * a wrong coefficient, but the definition: the noise `e = t - A * s` must be as small as s.
     */
    fun importKeyPair(
        privateKey: ByteArray,
        publicKey: ByteArray,
        secrets: Secrets = Secrets(),
    ): KeyPair = withSecrets(secrets) {
        requireEncapsulationKey(publicKey)
        val dk = decapsulationKey(privateKey, secrets)
        val belongs = encapsulationKeyIn(dk).contentEquals(publicKey) &&
            (privateKey.size == keyType.seedLength || hasSmallNoise(dk, secrets))
        require(belongs) { "$keyType private key does not belong to the public key" }
        KeyPair(publicKey, SoftwarePrivateKey(keyType, privateKey))
    }

    /** ML-KEM.Encaps_internal (Algorithm 17) for an already drawn 32-byte [m], after the check of §7.2. */
    fun encapsulate(
        publicKey: ByteArray,
        m: ByteArray,
        secrets: Secrets = Secrets(),
    ): KemEncapsulation = withSecrets(secrets) {
        requireEncapsulationKey(publicKey)
        // (K, r) = G(m || H(ek))
        val h = ByteArray(32)
        KeccakSponge.sha3(32).hash(publicKey, output = h)
        val keyAndSeed = secrets.bytes(64)
        KeccakSponge.sha3(64).hash(m, h, output = keyAndSeed)
        val ciphertext = ByteArray(algorithm.ciphertextLength)
        encrypt(publicKey, m, keyAndSeed, ciphertext, secrets)
        KemEncapsulation(ciphertext, sharedSecret = keyAndSeed.copyOf(32))
    }

    /**
     * ML-KEM.Decaps (Algorithm 21). A ciphertext that was tampered with is not an error: the result is then the
     * pseudorandom `J(z || c)` (implicit rejection, Algorithm 18, lines 7 to 11), and nothing tells the two apart.
     */
    fun decapsulate(
        privateKey: SoftwarePrivateKey,
        ciphertext: ByteArray,
        secrets: Secrets = Secrets(),
    ): ByteArray = withSecrets(secrets) {
        require(ciphertext.size == algorithm.ciphertextLength) {
            "$algorithm ciphertext must be ${algorithm.ciphertextLength} bytes, got ${ciphertext.size}"
        }
        val dk = decapsulationKey(secrets.materialOf(privateKey), secrets)
        val ek = encapsulationKeyIn(dk)
        val m = secrets.bytes(32)
        decrypt(dk, ciphertext, m, secrets)
        // (K', r') = G(m' || h)
        val hash = secrets.sponge(KeccakSponge.sha3(64))
        hash.absorb(m)
        hash.absorb(dk, vectorLength + ekLength, 32)
        val keyAndSeed = secrets.bytes(64)
        hash.squeeze(keyAndSeed)
        // K = J(z || c), the secret of a rejection
        val rejection = secrets.sponge(KeccakSponge.shake256())
        rejection.absorb(dk, dkLength - 32, 32)
        rejection.absorb(ciphertext)
        val secret = rejection.squeeze(32)

        val expected = secrets.bytes(ciphertext.size)
        encrypt(ek, m, keyAndSeed, expected, secrets)
        // Whether the ciphertexts are equal is a secret (§6.3): it becomes a mask and never a Boolean.
        var difference = 0
        for (i in ciphertext.indices) difference = difference or (ciphertext[i].toInt() xor expected[i].toInt())
        secrets.mask = ((difference and 0xFF) - 1) shr 31
        for (i in secret.indices) {
            val change = secrets.mask and (secret[i].toInt() xor keyAndSeed[i].toInt())
            secret[i] = (secret[i].toInt() xor change).toByte()
        }
        secret
    }

    /** The expanded key: from the seed, or [encoded] itself after the checks of §7.3. */
    private fun decapsulationKey(encoded: ByteArray, secrets: Secrets): ByteArray {
        if (encoded.size == keyType.seedLength) return expand(encoded, secrets)
        require(encoded.size == dkLength) {
            "$keyType private key must be ${keyType.seedLength} (seed) or $dkLength (expanded) bytes, " +
                "got ${encoded.size}"
        }
        val h = ByteArray(32)
        KeccakSponge.sha3(32).hash(encapsulationKeyIn(encoded), output = h)
        require(constantTimeEquals(h, encoded.copyOfRange(dkLength - 64, dkLength - 32))) {
            "$keyType private key does not have the hash of its encapsulation key"
        }
        return encoded
    }

    private fun encapsulationKeyIn(dk: ByteArray): ByteArray = dk.copyOfRange(vectorLength, vectorLength + ekLength)

    /** The type and the modulus check of §7.2: every coefficient is less than q. */
    private fun requireEncapsulationKey(ek: ByteArray) {
        require(ek.size == ekLength) { "$keyType encapsulation key must be $ekLength bytes, got ${ek.size}" }
        val t = IntArray(N)
        for (i in 0 until k) {
            unpackBits(ek, 384 * i, width = 12, into = t)
            require(t.all { it < ML_KEM_Q }) { "$keyType encapsulation key has a coefficient of q or more" }
        }
    }

    /**
     * ML-KEM.KeyGen_internal (Algorithm 16) with K-PKE.KeyGen (Algorithm 13): the expanded key of [seed] `d || z`, in
     * a buffer of [secrets].
     */
    internal fun expand(seed: ByteArray, secrets: Secrets): ByteArray {
        // (ρ, σ) = G(d || k)
        val g = secrets.sponge(KeccakSponge.sha3(64))
        g.absorb(seed, 0, 32)
        g.absorb(byteArrayOf(k.toByte()))
        val rhoAndSigma = secrets.bytes(64)
        g.squeeze(rhoAndSigma)
        val matrix = Matrix(rhoAndSigma, 0)
        val noise = Noise(rhoAndSigma, secrets)

        val dk = secrets.bytes(dkLength)
        val s = secrets.polynomials(k)
        for (polynomial in s) noise.next(eta1, polynomial).also { ntt(polynomial) }
        val e = secrets.polynomial()
        val t = secrets.polynomial()
        for (i in 0 until k) {
            matrix.multiplyRow(i, s, t)
            toMontgomery(t)
            noise.next(eta1, e)
            ntt(e)
            for (j in t.indices) t[j] = canonical(t[j] + e[j])
            packBits(t, width = 12, dk, vectorLength + 384 * i)
        }
        for (i in 0 until k) {
            for (j in s[i].indices) s[i][j] = canonical(s[i][j])
            packBits(s[i], width = 12, dk, 384 * i)
        }
        rhoAndSigma.copyInto(dk, 2 * vectorLength, 0, 32)
        val h = ByteArray(32)
        KeccakSponge.sha3(32).hash(encapsulationKeyIn(dk), output = h)
        h.copyInto(dk, dkLength - 64)
        seed.copyInto(dk, dkLength - 32, 32, 64)
        return dk
    }

    /** K-PKE.Encrypt (Algorithm 14): [m] under a checked [ek], the noise from the last 32 bytes of [keyAndSeed]. */
    private fun encrypt(ek: ByteArray, m: ByteArray, keyAndSeed: ByteArray, ciphertext: ByteArray, secrets: Secrets) {
        val matrix = Matrix(ek, vectorLength)
        val noise = Noise(keyAndSeed, secrets)
        val y = secrets.polynomials(k)
        for (polynomial in y) noise.next(eta1, polynomial).also { ntt(polynomial) }
        val e = secrets.polynomial()
        val sum = secrets.polynomial()
        for (i in 0 until k) {
            matrix.multiplyColumn(i, y, sum)
            inverseNtt(sum)
            noise.next(ETA2, e)
            for (j in sum.indices) sum[j] = compress(canonical(sum[j] + e[j]), du)
            packBits(sum, du, ciphertext, 32 * du * i)
        }
        val t = IntArray(N)
        sum.fill(0)
        for (i in 0 until k) {
            unpackBits(ek, 384 * i, width = 12, into = t)
            multiplyAndAdd(t, y[i], sum)
        }
        montgomeryReduce(sum)
        inverseNtt(sum)
        noise.next(ETA2, e)
        addMessage(m, sum)
        for (j in sum.indices) sum[j] = compress(canonical(sum[j] + e[j]), dv)
        packBits(sum, dv, ciphertext, 32 * du * k)
    }

    /** K-PKE.Decrypt (Algorithm 15) into the 32 bytes of [m]. */
    private fun decrypt(dk: ByteArray, ciphertext: ByteArray, m: ByteArray, secrets: Secrets) {
        val s = secrets.polynomial()
        val sum = secrets.polynomial()
        val polynomial = IntArray(N)
        for (i in 0 until k) {
            unpackBits(ciphertext, 32 * du * i, du, polynomial)
            for (j in polynomial.indices) polynomial[j] = decompress(polynomial[j], du)
            ntt(polynomial)
            unpackBits(dk, 384 * i, width = 12, into = s)
            multiplyAndAdd(s, polynomial, sum)
        }
        montgomeryReduce(sum)
        inverseNtt(sum)
        unpackBits(ciphertext, 32 * du * k, dv, polynomial)
        for (j in sum.indices) sum[j] = compress(canonical(decompress(polynomial[j], dv) - sum[j]), 1)
        packBits(sum, width = 1, m, 0)
    }

    /** Whether the s of an expanded key is what key generation makes, and leads to the t next to it with such an e. */
    private fun hasSmallNoise(dk: ByteArray, secrets: Secrets): Boolean {
        val matrix = Matrix(dk, 2 * vectorLength)
        val s = secrets.polynomials(k)
        var excess = 0
        for (i in 0 until k) {
            unpackBits(dk, 384 * i, width = 12, into = s[i])
            for (coefficient in s[i]) excess = excess or (ML_KEM_Q - 1 - coefficient)
            for (j in s[i].indices) s[i][j] = barrettReduce(s[i][j])
        }
        val t = IntArray(N)
        val e = secrets.polynomial()
        for (i in 0 until k) {
            matrix.multiplyRow(i, s, e)
            unpackBits(dk, vectorLength + 384 * i, width = 12, into = t)
            for (j in e.indices) e[j] = barrettReduce(montgomeryReduce(t[j]) - e[j])
            excess = excess or excessOfNoise(e)
        }
        for (polynomial in s) {
            montgomeryReduce(polynomial)
            excess = excess or excessOfNoise(polynomial)
        }
        return excess >= 0
    }

    /** Negative when a coefficient of the inverse NTT of [f] is further from zero than [eta1]. */
    private fun excessOfNoise(f: IntArray): Int {
        inverseNtt(f)
        var excess = 0
        for (coefficient in f) {
            val centred = barrettReduce(coefficient)
            excess = excess or (eta1 - centred) or (eta1 + centred)
        }
        return excess
    }

    /** The matrix Â of the 32-byte ρ at [offset] of [source], whose entries are made when they are needed. */
    private inner class Matrix(source: ByteArray, offset: Int) {
        private val shake128 = KeccakSponge.shake128()
        private val seed = ByteArray(34).also { source.copyInto(it, 0, offset, offset + 32) }
        private val block = ByteArray(KeccakSponge.SHAKE128_RATE)
        private val entry = IntArray(N)

        /** Row [i] of `Â * v / 2^16`. */
        fun multiplyRow(i: Int, v: Array<IntArray>, into: IntArray) =
            multiply(v, into) { j -> sample(row = i, column = j) }

        /** Row [i] of `Â^T * v / 2^16`. */
        fun multiplyColumn(i: Int, v: Array<IntArray>, into: IntArray) =
            multiply(v, into) { j -> sample(row = j, column = i) }

        private inline fun multiply(v: Array<IntArray>, into: IntArray, sample: (Int) -> Unit) {
            into.fill(0)
            for (j in 0 until k) {
                sample(j)
                multiplyAndAdd(entry, v[j], into)
            }
            montgomeryReduce(into)
        }

        private fun sample(row: Int, column: Int) {
            seed[32] = column.toByte()
            seed[33] = row.toByte()
            sampleNtt(shake128, seed, block, entry)
        }
    }

    /** The noise of K-PKE: SamplePolyCBD(PRF(seed, N)) for N = 0, 1, ..., from the last 32 bytes of [source]. */
    private class Noise(source: ByteArray, secrets: Secrets) {
        private val shake256 = secrets.sponge(KeccakSponge.shake256())
        private val seed = secrets.bytes(33).also { source.copyInto(it, 0, 32, 64) }
        private val bytes = secrets.bytes(64 * 3)

        fun next(eta: Int, into: IntArray) {
            shake256.absorb(seed)
            shake256.squeeze(bytes, 0, 64 * eta)
            shake256.wipe()
            seed[32]++
            sampleCentredBinomial(eta, bytes, into)
        }
    }

    companion object {
        /** `m`, the encapsulation randomness (Algorithm 20, line 1). */
        const val MESSAGE_LENGTH: Int = 32

        private const val ETA2 = 2

        fun of(type: KeyType): MlKem? = entries.firstOrNull { it.keyType == type }

        fun of(algorithm: KemAlgorithm): MlKem? = entries.firstOrNull { it.algorithm == algorithm }
    }
}
