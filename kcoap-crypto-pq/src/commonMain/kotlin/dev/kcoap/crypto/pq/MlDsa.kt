package dev.kcoap.crypto.pq

import dev.kcoap.common.constantTimeEquals
import dev.kcoap.crypto.KeccakSponge
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.SoftwarePrivateKey

/**
 * ML-DSA (FIPS 204) with its parameter sets (§4, Table 1): pure ML-DSA, not HashML-DSA, with the empty context string,
 * as COSE uses it (RFC 9964 §5). The names in the code are those of the standard.
 *
 * Every function here is deterministic: the caller draws the randomness FIPS 204 asks for (`ξ` for key generation,
 * `rnd` for signing) and passes it in, which is what lets NIST's vectors replay through the public backend.
 * It takes its buffers from [Secrets] of its own, or from those a test passes in to look at them afterwards.
 *
 * Private keys come in the two encodings of [KeyType], told apart by their length:
 *  - the 32-byte seed `ξ` of ML-DSA.KeyGen (Algorithm 1), which is expanded on every use;
 *  - the expanded private key `sk = ρ || K || tr || s1 || s2 || t0` of skEncode (Algorithm 24). Every use computes the
 *    public key from it again and compares `t0` and `tr`, so a damaged key fails instead of making signatures that
 *    nobody can verify or that tell about the key. Only a wrong `K` cannot be found: it is a random value that nothing
 *    else depends on.
 *
 * @param k the rows of the matrix Â, and the polynomials of s2 and t.
 * @param l its columns, and the polynomials of s1, y and z.
 * @param eta how far the coefficients of s1 and s2 are from zero at most.
 * @param tau the coefficients of the challenge c that are not zero.
 * @param gamma1Bits the coefficients of y are at most `2^gamma1Bits` away from zero.
 * @param gamma2 the range of the low bits.
 * @param omega the most ones in a hint.
 */
internal enum class MlDsa(
    val algorithm: SignatureAlgorithm,
    private val k: Int,
    private val l: Int,
    private val eta: Int,
    private val tau: Int,
    private val gamma1Bits: Int,
    private val gamma2: Int,
    private val omega: Int,
) {
    ML_DSA_44(SignatureAlgorithm.ML_DSA_44, k = 4, l = 4, eta = 2, tau = 39, gamma1Bits = 17, GAMMA2_88, omega = 80),
    ML_DSA_65(SignatureAlgorithm.ML_DSA_65, k = 6, l = 5, eta = 4, tau = 49, gamma1Bits = 19, GAMMA2_32, omega = 55),
    ML_DSA_87(SignatureAlgorithm.ML_DSA_87, k = 8, l = 7, eta = 2, tau = 60, gamma1Bits = 19, GAMMA2_32, omega = 75),
    ;

    val keyType: KeyType get() = algorithm.keyType

    private val gamma1 = 1 shl gamma1Bits

    /** The most that `c * s1` or `c * s2` changes a coefficient. */
    private val beta = tau * eta

    /** The widths, in bits, of the coefficients of s1 and s2, of z, and of w1 in their encodings. */
    private val sWidth = if (eta == 2) 3 else 4
    private val zWidth = gamma1Bits + 1
    private val w1Width = if (gamma2 == GAMMA2_88) 6 else 4

    /** The length of the commitment hash c~: a quarter of the security strength λ in bits. */
    private val challengeLength = algorithm.signatureLength - 32 * zWidth * l - omega - k

    /** ML-DSA.KeyGen (Algorithm 1) for an already drawn [seed] `ξ`, which becomes the private key. */
    fun generateKeyPair(seed: ByteArray, secrets: Secrets = Secrets()): KeyPair = withSecrets(secrets) {
        KeyPair(expandSeed(seed, secrets).publicKey, SoftwarePrivateKey(keyType, seed))
    }

    /** Wraps a seed or an expanded private key with its public key, after checking that both belong together. */
    fun importKeyPair(
        privateKey: ByteArray,
        publicKey: ByteArray,
        secrets: Secrets = Secrets(),
    ): KeyPair = withSecrets(secrets) {
        requirePublicKeyLength(publicKey)
        require(expand(privateKey, secrets).publicKey.contentEquals(publicKey)) {
            "$keyType private key does not belong to the public key"
        }
        KeyPair(publicKey, SoftwarePrivateKey(keyType, privateKey))
    }

    /** ML-DSA.Sign (Algorithm 2) with an empty context: hedged by the 32 random bytes of [rnd]. */
    fun sign(
        privateKey: SoftwarePrivateKey,
        data: ByteArray,
        rnd: ByteArray,
        secrets: Secrets = Secrets(),
    ): ByteArray = withSecrets(secrets) {
        Signer(expand(secrets.materialOf(privateKey), secrets), data, rnd, secrets).sign()
    }

    /**
     * ML-DSA.Verify (Algorithm 3) with an empty context. False for a signature that is wrong or malformed.
     *
     * Its time may depend on its input. What it computes from that is wiped all the same, since a message or a signature
     * can be confidential (§3.6.3), as those of EDHOC are, which travel encrypted.
     */
    fun verify(
        publicKey: ByteArray,
        data: ByteArray,
        signature: ByteArray,
        secrets: Secrets = Secrets(),
    ): Boolean {
        requirePublicKeyLength(publicKey)
        if (signature.size != algorithm.signatureLength) return false
        return withSecrets(secrets) { isSignature(publicKey, data, signature, secrets) }
    }

    /** ML-DSA.Verify_internal (Algorithm 8). The matrix may stay in memory (§3.6.3). */
    private fun isSignature(publicKey: ByteArray, data: ByteArray, signature: ByteArray, secrets: Secrets): Boolean {
        val hints = secrets.polynomials(k)
        if (!unpackHints(signature, omega, hints)) return false
        val z = secrets.polynomials(l)
        for (j in 0 until l) {
            unpackBits(signature, challengeLength + 32 * zWidth * j, zWidth, z[j])
            for (n in 0 until N) z[j][n] = gamma1 - z[j][n]
            if (excess(z[j], gamma1 - beta) < 0) return false
            for (n in 0 until N) z[j][n] = addQ(z[j][n])
            mlDsaNtt(z[j])
        }
        val shake256 = secrets.sponge(KeccakSponge.shake256())
        val tr = secrets.bytes(TR_LENGTH)
        shake256.hash(publicKey, output = tr)
        val mu = secrets.bytes(MU_LENGTH)
        shake256.hash(tr, EMPTY_CONTEXT, data, output = mu)
        val received = secrets.bytes(challengeLength)
        signature.copyInto(received, endIndex = challengeLength)
        val challenge = secrets.polynomial()
        sampleInBall(tau, shake256, received, secrets.bytes(CHALLENGE_BYTES), challenge)
        mlDsaNtt(challenge)
        // w' = A * z - c * t1 * 2^d, row by row, and w1' = UseHint(h, w')
        val matrix = expandMatrix(publicKey)
        val w1 = secrets.bytes(32 * w1Width * k)
        val t1 = secrets.polynomial()
        val w = secrets.polynomial()
        for (i in 0 until k) {
            unpackBits(publicKey, 32 + 32 * T1_WIDTH * i, T1_WIDTH, t1)
            // The product with -t1 is added.
            for (n in 0 until N) t1[n] = subtractQ(ML_DSA_Q - (t1[n] shl D))
            mlDsaNtt(t1)
            multiplyRow(matrix, i, z, w)
            multiplyNttAndAdd(challenge, t1, w)
            mlDsaInverseNtt(w)
            for (n in 0 until N) w[n] = useHint(hints[i][n], w[n], gamma2)
            packBits(w, w1Width, w1, 32 * w1Width * i)
        }
        val computed = secrets.bytes(challengeLength)
        shake256.hash(mu, w1, output = computed)
        return constantTimeEquals(received, computed)
    }

    private fun requirePublicKeyLength(publicKey: ByteArray) {
        require(publicKey.size == keyType.publicKeyLength) {
            "$keyType public key must be ${keyType.publicKeyLength} bytes, got ${publicKey.size}"
        }
    }

    /** A private key as signing needs it. s1 is in the NTT domain; s2 and t0 are not. */
    private class ExpandedKey(
        val matrix: Array<IntArray>,
        val signingSeed: ByteArray,
        val s1: Array<IntArray>,
        val s2: Array<IntArray>,
        val t0: Array<IntArray>,
        val tr: ByteArray,
        val publicKey: ByteArray,
    )

    private fun expand(encoded: ByteArray, secrets: Secrets): ExpandedKey = when (encoded.size) {
        keyType.seedLength -> expandSeed(encoded, secrets)
        keyType.expandedPrivateKeyLength -> decodeKey(encoded, secrets)
        else -> throw IllegalArgumentException(
            "$keyType private key must be ${keyType.seedLength} (seed) or ${keyType.expandedPrivateKeyLength} " +
                "(expanded) bytes, got ${encoded.size}",
        )
    }

    /** ML-DSA.KeyGen_internal (Algorithm 6). */
    private fun expandSeed(seed: ByteArray, secrets: Secrets): ExpandedKey {
        // (ρ, ρ', K) = H(ξ || k || l, 128)
        val shake256 = secrets.sponge(KeccakSponge.shake256())
        val seeds = secrets.bytes(128)
        shake256.hash(seed, byteArrayOf(k.toByte(), l.toByte()), output = seeds)
        // ExpandS (Algorithm 33): ρ' and a number of two bytes for every polynomial.
        val polynomialSeed = secrets.bytes(66)
        seeds.copyInto(polynomialSeed, 0, 32, 96)
        val block = secrets.bytes(KeccakSponge.SHAKE256_RATE)
        val candidates = secrets.numbers(N + 2 * block.size)
        val s = secrets.polynomials(l + k)
        for (r in s.indices) {
            polynomialSeed[64] = r.toByte()
            sampleBounded(eta, shake256, polynomialSeed, block, candidates, s[r])
        }
        val signingSeed = secrets.bytes(32)
        seeds.copyInto(signingSeed, 0, 96, 128)
        return complete(seeds, signingSeed, s.copyOfRange(0, l), s.copyOfRange(l, l + k), secrets)
    }

    /** skDecode (Algorithm 25), with the checks that its input is a key. */
    private fun decodeKey(sk: ByteArray, secrets: Secrets): ExpandedKey {
        val signingSeed = secrets.bytes(32)
        sk.copyInto(signingSeed, 0, 32, 64)
        var offset = 64 + TR_LENGTH
        val s = secrets.polynomials(l + k)
        var isWrong = 0
        for (polynomial in s) {
            unpackBits(sk, offset, sWidth, polynomial)
            offset += 32 * sWidth
            for (n in 0 until N) {
                isWrong = isWrong or ((2 * eta - polynomial[n]) ushr 31)
                polynomial[n] = addQ(eta - polynomial[n])
            }
        }
        val key = complete(sk, signingSeed, s.copyOfRange(0, l), s.copyOfRange(l, l + k), secrets)
        val t0 = secrets.polynomial()
        for (polynomial in key.t0) {
            unpackBits(sk, offset, D, t0)
            offset += 32 * D
            for (n in 0 until N) isWrong = isWrong or (addQ((1 shl (D - 1)) - t0[n]) xor polynomial[n])
        }
        val hasTr = constantTimeEquals(key.tr, sk.copyOfRange(64, 64 + TR_LENGTH))
        require(isWrong == 0 && hasTr) { "The parts of the $keyType private key do not belong together" }
        return key
    }

    /** What follows from ρ, the first 32 bytes of [source], and s1 and s2 (Algorithm 6, lines 3 to 9). */
    private fun complete(
        source: ByteArray,
        signingSeed: ByteArray,
        s1: Array<IntArray>,
        s2: Array<IntArray>,
        secrets: Secrets,
    ): ExpandedKey {
        val matrix = expandMatrix(source)
        for (polynomial in s1) mlDsaNtt(polynomial)
        val t0 = secrets.polynomials(k)
        val publicKey = ByteArray(keyType.publicKeyLength)
        source.copyInto(publicKey, 0, 0, 32)
        val t1 = IntArray(N)
        for (i in 0 until k) {
            multiplyRow(matrix, i, s1, t0[i])
            mlDsaInverseNtt(t0[i])
            for (n in 0 until N) {
                val t = subtractQ(t0[i][n] + s2[i][n])
                t1[n] = power2RoundHigh(t)
                t0[i][n] = addQ(t - (t1[n] shl D))
            }
            packBits(t1, T1_WIDTH, publicKey, 32 + 32 * T1_WIDTH * i)
        }
        val tr = ByteArray(TR_LENGTH)
        KeccakSponge.shake256().hash(publicKey, output = tr)
        return ExpandedKey(matrix, signingSeed, s1, s2, t0, tr, publicKey)
    }

    /** ExpandA (Algorithm 32) of ρ, the first 32 bytes of [source]: the entries of Â, row by row. */
    private fun expandMatrix(source: ByteArray): Array<IntArray> {
        val shake128 = KeccakSponge.shake128()
        val seed = source.copyOf(34)
        val block = ByteArray(KeccakSponge.SHAKE128_RATE)
        return Array(k * l) { index ->
            seed[32] = (index % l).toByte()
            seed[33] = (index / l).toByte()
            IntArray(N).also { sampleMatrixEntry(shake128, seed, block, it) }
        }
    }

    /** Row [i] of the [matrix] times [v], in the NTT domain and divided by 2^32. */
    private fun multiplyRow(matrix: Array<IntArray>, i: Int, v: Array<IntArray>, into: IntArray) {
        into.fill(0)
        for (j in 0 until l) multiplyNttAndAdd(matrix[i * l + j], v[j], into)
    }

    /** ML-DSA.Sign_internal (Algorithm 7): one signature, in as many rounds as it takes. */
    private inner class Signer(private val key: ExpandedKey, data: ByteArray, rnd: ByteArray, secrets: Secrets) {
        private val shake256 = secrets.sponge(KeccakSponge.shake256())
        private val mu = secrets.bytes(MU_LENGTH)

        /** ρ'' and the number of a polynomial of y in two bytes. */
        private val maskSeed = secrets.bytes(66)
        private val maskBytes = secrets.bytes(32 * zWidth)
        private val w1 = secrets.bytes(32 * w1Width * k)
        private val challengeHash = secrets.bytes(challengeLength)
        private val challengeBytes = secrets.bytes(CHALLENGE_BYTES)
        private val challenge = secrets.polynomial()
        private val z = secrets.polynomials(l)
        private val y = secrets.polynomials(l)
        private val w = secrets.polynomials(k)
        private val high = secrets.polynomials(k)
        private val low = secrets.polynomial()
        private val product = secrets.polynomial()

        init {
            shake256.hash(key.tr, EMPTY_CONTEXT, data, output = mu)
            val rho = secrets.bytes(64)
            shake256.hash(key.signingSeed, rnd, mu, output = rho)
            rho.copyInto(maskSeed)
            for (polynomial in key.s2) mlDsaNtt(polynomial)
            for (polynomial in key.t0) mlDsaNtt(polynomial)
        }

        /**
         * Repeats the rounds until one gives a signature, without a limit, as appendix C recommends. How many it takes,
         * and which of the two checks a round failed, does not depend on the key, so it may show.
         */
        fun sign(): ByteArray {
            var counter = 0
            while (true) {
                commit(counter)
                if (respond() && makeHints()) return encode()
                counter += l
            }
        }

        /** Lines 11 to 17: a new mask y, its commitment w1, and the challenge that follows. */
        private fun commit(counter: Int) {
            for (j in 0 until l) {
                // ExpandMask (Algorithm 34)
                maskSeed[64] = (counter + j).toByte()
                maskSeed[65] = ((counter + j) ushr 8).toByte()
                shake256.hash(maskSeed, output = maskBytes)
                unpackBits(maskBytes, 0, zWidth, z[j])
                for (n in 0 until N) {
                    z[j][n] = gamma1 - z[j][n]
                    y[j][n] = addQ(z[j][n])
                }
                mlDsaNtt(y[j])
            }
            for (i in 0 until k) {
                multiplyRow(key.matrix, i, y, w[i])
                mlDsaInverseNtt(w[i])
                for (n in 0 until N) high[i][n] = highBits(w[i][n], gamma2)
                packBits(high[i], w1Width, w1, 32 * w1Width * i)
            }
            shake256.hash(mu, w1, output = challengeHash)
            sampleInBall(tau, shake256, challengeHash, challengeBytes, challenge)
            mlDsaNtt(challenge)
        }

        /**
         * Lines 18 to 23: z = y + c * s1 and w - c * s2, and whether both are small enough to tell nothing of the key.
         * It looks at every coefficient and only says whether one was too large, not which.
         */
        private fun respond(): Boolean {
            var excess = 0
            for (j in 0 until l) {
                multiplyChallenge(key.s1[j])
                for (n in 0 until N) z[j][n] += centred(product[n])
                excess = excess or excess(z[j], gamma1 - beta)
            }
            for (i in 0 until k) {
                multiplyChallenge(key.s2[i])
                for (n in 0 until N) {
                    w[i][n] = addQ(w[i][n] - product[n])
                    high[i][n] = highBits(w[i][n], gamma2)
                    low[n] = lowBits(w[i][n], high[i][n], gamma2)
                }
                excess = excess or excess(low, gamma2 - beta)
            }
            return excess >= 0
        }

        /**
         * Lines 25 to 28: replaces w with the hint, which is 1 where c * t0 changes the high bits, and says whether
         * c * t0 is small enough and the ones in the hint are few enough.
         */
        private fun makeHints(): Boolean {
            var excess = 0
            var count = 0
            for (i in 0 until k) {
                multiplyChallenge(key.t0[i])
                for (n in 0 until N) {
                    val change = highBits(subtractQ(w[i][n] + product[n]), gamma2) xor high[i][n]
                    w[i][n] = (change or -change) ushr 31
                    count += w[i][n]
                    low[n] = centred(product[n])
                }
                excess = excess or excess(low, gamma2)
            }
            return (excess or (omega - count)) >= 0
        }

        /** The polynomial [f] times the challenge, canonical, in [product]. */
        private fun multiplyChallenge(f: IntArray) {
            product.fill(0)
            multiplyNttAndAdd(challenge, f, product)
            mlDsaInverseNtt(product)
        }

        /** sigEncode (Algorithm 26). */
        private fun encode(): ByteArray {
            val signature = ByteArray(algorithm.signatureLength)
            challengeHash.copyInto(signature)
            for (j in 0 until l) {
                for (n in 0 until N) z[j][n] = gamma1 - z[j][n]
                packBits(z[j], zWidth, signature, challengeLength + 32 * zWidth * j)
            }
            packHints(w, omega, signature)
            return signature
        }
    }

    companion object {
        /** `rnd` for hedged signing (Algorithm 2, line 5). */
        const val RND_LENGTH: Int = 32

        private const val TR_LENGTH = 64
        private const val MU_LENGTH = 64

        /** The bits of a coefficient of t1 in the public key: those of q - 1 without the [D] that are dropped. */
        private const val T1_WIDTH = 23 - D

        /** What stands between tr and the message: 0 for pure ML-DSA, and the length of the context (Algorithm 2). */
        private val EMPTY_CONTEXT = byteArrayOf(0, 0)

        fun of(type: KeyType): MlDsa? = entries.firstOrNull { it.keyType == type }

        fun of(algorithm: SignatureAlgorithm): MlDsa? = entries.firstOrNull { it.algorithm == algorithm }
    }
}
