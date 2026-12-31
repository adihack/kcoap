package dev.kcoap.crypto.pq

import dev.kcoap.crypto.KeccakSponge

/*
 * Polynomials of ML-DSA (FIPS 204 §7), 256 coefficients modulo q = 8380417 in an IntArray. A coefficient has 23 bits,
 * so the product of two needs 46. A Long would hold it, but it is slow in JavaScript: the high half of a product comes
 * from four products of 16-bit halves instead, and the low half from the Int multiplication, which drops the rest.
 *
 * Coefficients are "canonical", between 0 and q - 1, or "centred", between -q/2 and q/2; inside the NTT they grow to a
 * multiple of q that still fits. No branch, no array index and no division depends on a coefficient, except where the
 * KDoc says so: the matrix, the challenge and the hint are public, and so is all of a verification.
 */

internal const val ML_DSA_Q = 8380417

private const val Q = ML_DSA_Q

/** q^-1 modulo 2^32. */
private const val Q_INVERSE = 58728449

/** 2^32 / 256 modulo q: scales the inverse NTT, and undoes the factor 1/2^32 of [montgomeryProduct]. */
private const val INVERSE_NTT_SCALE = 16382

/** The dropped bits of t (FIPS 204 §4). */
internal const val D = 13

/** ζ^BitRev8(i) for ζ = 1753 (FIPS 204 §7.5). */
private val ZETAS: IntArray = IntArray(N).also { table ->
    var power = 1L
    for (i in table.indices) {
        table[reverseBits(i, 8)] = power.toInt()
        power = power * 1753 % Q
    }
}

/** For every factor of [ZETAS] the quotient that [product] takes. */
private val ZETA_QUOTIENTS: IntArray = IntArray(N) { quotientOf(ZETAS[it]) }

private val INVERSE_NTT_SCALE_QUOTIENT = quotientOf(INVERSE_NTT_SCALE)

/** `factor * 2^32 / q`, rounded down. */
private fun quotientOf(factor: Int): Int = ((factor.toLong() shl 32) / Q).toInt()

/** The high 32 bits of the product of [a] and [b], both without a sign. */
internal fun highProduct(a: Int, b: Int): Int {
    val aLow = a and 0xFFFF
    val aHigh = a ushr 16
    val bLow = b and 0xFFFF
    val bHigh = b ushr 16
    val middle = aHigh * bLow + ((aLow * bLow) ushr 16)
    return aHigh * bHigh + (middle ushr 16) + ((aLow * bHigh + (middle and 0xFFFF)) ushr 16)
}

/**
 * [a] times a constant [factor] modulo q, less than 2q, for any [a] without a sign (Shoup's method): [quotient], which
 * belongs to the factor, tells how often q goes into the product, at most one too few.
 */
private fun product(a: Int, factor: Int, quotient: Int): Int = a * factor - highProduct(a, quotient) * Q

/** `a * b / 2^32` modulo q, between 1 and 2q - 1, for two numbers without a sign whose product is below 2^32 q. */
internal fun montgomeryProduct(a: Int, b: Int): Int =
    highProduct(a, b) - highProduct(a * b * Q_INVERSE, Q) + Q

/** [value] less q, if it is q or more: canonical for a [value] below 2q. */
internal fun subtractQ(value: Int): Int {
    val difference = value - Q
    return difference + ((difference shr 31) and Q)
}

/** The canonical form of any [value] that is not negative. */
internal fun canonicalOf(value: Int): Int = subtractQ(value - (value ushr 23) * Q)

/** The centred form of a [value] between -q/2 and q - 1. */
internal fun centred(value: Int): Int = value - (((Q / 2 - value) shr 31) and Q)

/** [value] plus q, if it is negative. */
internal fun addQ(value: Int): Int = value + ((value shr 31) and Q)

/** NTT (FIPS 204 Algorithm 41) of canonical coefficients, less than 17q in the end. */
internal fun mlDsaNtt(w: IntArray) {
    val zetas = ZETAS
    val quotients = ZETA_QUOTIENTS
    var m = 0
    var length = 128
    while (length >= 1) {
        var start = 0
        while (start < N) {
            m++
            val zeta = zetas[m]
            val quotient = quotients[m]
            for (j in start until start + length) {
                val t = product(w[j + length], zeta, quotient)
                w[j + length] = w[j] - t + 2 * Q
                w[j] = w[j] + t
            }
            start += 2 * length
        }
        length = length shr 1
    }
}

/**
 * The inverse NTT (FIPS 204 Algorithm 42) times 2^32, of any coefficients that are not negative, canonical in the end.
 * A coefficient doubles in every layer, from q to 256 q at most, which is just below 2^31.
 */
internal fun mlDsaInverseNtt(w: IntArray) {
    val zetas = ZETAS
    val quotients = ZETA_QUOTIENTS
    for (i in w.indices) w[i] = canonicalOf(w[i])
    var m = N
    var length = 1
    var bound = Q
    while (length < N) {
        var start = 0
        while (start < N) {
            m--
            // The standard multiplies by -ζ: here the difference has the other sign.
            val zeta = zetas[m]
            val quotient = quotients[m]
            for (j in start until start + length) {
                val t = w[j]
                val u = w[j + length]
                w[j] = t + u
                w[j + length] = product(u - t + bound, zeta, quotient)
            }
            start += 2 * length
        }
        length = length shl 1
        bound = bound shl 1
    }
    for (i in w.indices) w[i] = subtractQ(product(w[i], INVERSE_NTT_SCALE, INVERSE_NTT_SCALE_QUOTIENT))
}

/** Adds the product of [f] and [g] in the NTT domain, divided by 2^32, to [sum]: less than 2q for each call. */
internal fun multiplyNttAndAdd(f: IntArray, g: IntArray, sum: IntArray) {
    for (i in sum.indices) sum[i] += montgomeryProduct(f[i], g[i])
}

/**
 * RejNTTPoly (FIPS 204 Algorithm 30): an entry of the matrix Â from the 34 bytes of [seed], drawing until it has 256
 * coefficients. Not in constant time, since seed and matrix are public.
 */
internal fun sampleMatrixEntry(shake128: KeccakSponge, seed: ByteArray, block: ByteArray, into: IntArray) {
    shake128.absorb(seed)
    var count = 0
    while (count < N) {
        shake128.squeeze(block)
        var i = 0
        while (i < block.size && count < N) {
            val value = (block[i].toInt() and 0xFF) or ((block[i + 1].toInt() and 0xFF) shl 8) or
                ((block[i + 2].toInt() and 0x7F) shl 16)
            if (value < Q) into[count++] = value
            i += 3
        }
    }
    shake128.wipe()
}

/**
 * RejBoundedPoly (FIPS 204 Algorithm 31) for an [eta] of 2 or 4: canonical coefficients at most [eta] away from zero.
 *
 * Every half byte is stored, and the count goes on only when it is one that the standard takes, so there is no branch
 * on a secret. Which half bytes it did not take can still show, in where the next one is stored and in how many blocks
 * are drawn. That tells nothing about the coefficients: the others are independent of it, being bits of a SHAKE.
 *
 * @param block room for one block of SHAKE256.
 * @param candidates room for 256 coefficients and two for each byte of a block.
 */
internal fun sampleBounded(
    eta: Int,
    shake256: KeccakSponge,
    seed: ByteArray,
    block: ByteArray,
    candidates: IntArray,
    into: IntArray,
) {
    val limit = if (eta == 2) 15 else 9
    shake256.absorb(seed)
    var count = 0
    while (count < N) {
        shake256.squeeze(block)
        for (byte in block) {
            for (shift in 0..4 step 4) {
                val half = (byte.toInt() ushr shift) and 0x0F
                candidates[count] = half
                count += (half - limit) ushr 31
            }
        }
    }
    shake256.wipe()
    for (i in into.indices) {
        // CoeffFromHalfByte (Algorithm 15): 2 - (half mod 5), the quotient by a multiplication, or 4 - half.
        val half = candidates[i]
        into[i] = addQ(if (eta == 2) 2 - (half - ((205 * half) ushr 10) * 5) else 4 - half)
    }
}

/**
 * SampleInBall (FIPS 204 Algorithm 29): the challenge with [tau] coefficients of 1 or -1, canonical, from [seed].
 *
 * Its array indexes are the positions of these. The challenge of a signature is public. That of a round that signing
 * throws away is not published. Alone it tells nothing about the key, as long as the hash behaves like a random oracle
 * and the commitment w1 is hard to guess (specification of Dilithium, round 3, §5.5). With the z of that round it would.
 *
 * @param bytes room for [CHALLENGE_BYTES]: those of the signs, and one for a position.
 */
internal fun sampleInBall(tau: Int, shake256: KeccakSponge, seed: ByteArray, bytes: ByteArray, into: IntArray) {
    into.fill(0)
    shake256.absorb(seed)
    shake256.squeeze(bytes, 0, SIGN_BYTES)
    for (i in N - tau until N) {
        do shake256.squeeze(bytes, SIGN_BYTES, 1) while ((bytes[SIGN_BYTES].toInt() and 0xFF) > i)
        val j = bytes[SIGN_BYTES].toInt() and 0xFF
        val bit = i + tau - N
        into[i] = into[j]
        into[j] = addQ(1 - 2 * ((bytes[bit ushr 3].toInt() ushr (bit and 7)) and 1))
    }
    shake256.wipe()
}

private const val SIGN_BYTES = 8

/** What [sampleInBall] needs room for. */
internal const val CHALLENGE_BYTES = SIGN_BYTES + 1

/** The high part of Power2Round (FIPS 204 Algorithm 35) of a canonical [r]; `r - high * 2^13` is the low one. */
internal fun power2RoundHigh(r: Int): Int = (r + (1 shl (D - 1)) - 1) shr D

/**
 * HighBits (FIPS 204 Algorithm 37) of a canonical [r], for the [gamma2] of ML-DSA-44, (q - 1) / 88, or of the other two
 * sets, (q - 1) / 32. The quotient by 2 gamma2 comes from a multiplication, since the time of a division would depend
 * on [r], which is secret in a round that is thrown away. The tests compare every [r] with the definition.
 */
internal fun highBits(r: Int, gamma2: Int): Int {
    val rounded = (r + 127) ushr 7
    if (gamma2 == GAMMA2_32) return ((rounded * 1025 + (1 shl 21)) ushr 22) and 15
    val high = (rounded * 11275 + (1 shl 23)) ushr 24
    // 44 stands for q - 1, whose high part is 0.
    return high xor (((43 - high) shr 31) and high)
}

/** LowBits (FIPS 204 Algorithm 38), centred, of a canonical [r] whose [highBits] are [high]. */
internal fun lowBits(r: Int, high: Int, gamma2: Int): Int = centred(r - high * 2 * gamma2)

/** UseHint (FIPS 204 Algorithm 40) for a [hint] of 0 or 1. Not in constant time: only a verifier needs it. */
internal fun useHint(hint: Int, r: Int, gamma2: Int): Int {
    val high = highBits(r, gamma2)
    if (hint == 0) return high
    val count = (Q - 1) / (2 * gamma2)
    return if (lowBits(r, high, gamma2) > 0) (high + 1) % count else (high + count - 1) % count
}

/** Negative when a centred coefficient of [f] is [bound] or more away from zero. */
internal fun excess(f: IntArray, bound: Int): Int {
    var result = 0
    for (coefficient in f) result = result or (bound - 1 - coefficient) or (bound - 1 + coefficient)
    return result
}

/** gamma2 of ML-DSA-65 and ML-DSA-87. */
internal const val GAMMA2_32 = (Q - 1) / 32

/** gamma2 of ML-DSA-44. */
internal const val GAMMA2_88 = (Q - 1) / 88
