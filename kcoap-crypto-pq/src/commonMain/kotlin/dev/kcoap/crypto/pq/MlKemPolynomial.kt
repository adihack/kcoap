package dev.kcoap.crypto.pq

import dev.kcoap.crypto.KeccakSponge

/*
 * Polynomials of ML-KEM (FIPS 203 §4), 256 coefficients modulo q = 3329 in an IntArray. All arithmetic stays within an
 * Int, which JavaScript computes fast, and products with secret coefficients are reduced as Montgomery (R = 2^16) and
 * Barrett do it. No branch, no array index and no division depends on a coefficient, except in [sampleNtt], whose
 * output is public.
 *
 * "Centred" means between -q/2 and q/2, "canonical" between 0 and q - 1.
 */

internal const val ML_KEM_Q = 3329

private const val Q = ML_KEM_Q

/** q^-1 modulo 2^16. */
private const val Q_INVERSE = 62209

/** 2^16 modulo q, a one in Montgomery's form. */
private const val R = 2285

/** 2^32 modulo q: a Montgomery product with it brings a coefficient into Montgomery's form. */
private const val R_SQUARED = 1353

/** 2^32 / 128 modulo q: scales the inverse NTT, and undoes the factor 1/2^16 of [montgomeryReduce]. */
private const val INVERSE_NTT_SCALE = 1441

/** ζ^BitRev7(i) for ζ = 17 (FIPS 203 §4.3), centred and in Montgomery's form. */
private val ZETAS: IntArray = IntArray(128).also { table ->
    var power = R
    for (i in table.indices) {
        table[reverseBits(i, 7)] = if (power > Q / 2) power - Q else power
        power = power * 17 % Q
    }
}

/** BitRev of FIPS 203 §4.3 and FIPS 204 Algorithm 43: the [width] low bits of [value] in reverse. */
internal fun reverseBits(value: Int, width: Int): Int {
    var result = 0
    for (i in 0 until width) result = result or (((value ushr i) and 1) shl (width - 1 - i))
    return result
}

/** `value / 2^16` modulo q, between -q and q, for a [value] between -2^15 q and 2^15 q. */
internal fun montgomeryReduce(value: Int): Int {
    val multiple = ((value * Q_INVERSE) shl 16) shr 16
    return (value - multiple * Q) shr 16
}

/** [value] modulo q, centred, for a [value] between -23 q and 23 q. */
internal fun barrettReduce(value: Int): Int = value - ((20159 * value + (1 shl 25)) shr 26) * Q

/** The canonical form of what [barrettReduce] takes. */
internal fun canonical(value: Int): Int {
    val centred = barrettReduce(value)
    return centred + ((centred shr 31) and Q)
}

/** NTT (FIPS 203 Algorithm 9) of coefficients between -q and q, centred in the end. */
internal fun ntt(f: IntArray) {
    val zetas = ZETAS
    var k = 1
    var length = 128
    while (length >= 2) {
        var start = 0
        while (start < N) {
            val zeta = zetas[k++]
            for (j in start until start + length) {
                val t = montgomeryReduce(zeta * f[j + length])
                f[j + length] = f[j] - t
                f[j] = f[j] + t
            }
            start += 2 * length
        }
        length = length shr 1
    }
    for (i in f.indices) f[i] = barrettReduce(f[i])
}

/** The inverse NTT (FIPS 203 Algorithm 10) times 2^16, of coefficients between -q and q, which stay between those. */
internal fun inverseNtt(f: IntArray) {
    val zetas = ZETAS
    var k = 127
    var length = 2
    while (length <= 128) {
        var start = 0
        while (start < N) {
            val zeta = zetas[k--]
            for (j in start until start + length) {
                val t = f[j]
                f[j] = barrettReduce(t + f[j + length])
                f[j + length] = montgomeryReduce(zeta * (f[j + length] - t))
            }
            start += 2 * length
        }
        length = length shl 1
    }
    for (i in f.indices) f[i] = montgomeryReduce(f[i] * INVERSE_NTT_SCALE)
}

/**
 * Adds the product of [f] and [g] in the NTT domain (MultiplyNTTs, FIPS 203 Algorithm 11) to [sum], without reducing
 * it. With [f] between 0 and 4095 and [g] centred, four products fit what [montgomeryReduce] takes, as many as a row of
 * the matrix has. That reduction divides by 2^16, which [inverseNtt] or [toMontgomery] makes good.
 */
internal fun multiplyAndAdd(f: IntArray, g: IntArray, sum: IntArray) {
    val zetas = ZETAS
    for (i in 0 until 64) {
        val zeta = zetas[64 + i]
        val a = 4 * i
        sum[a] += f[a] * g[a] + montgomeryReduce(f[a + 1] * g[a + 1]) * zeta
        sum[a + 1] += f[a] * g[a + 1] + f[a + 1] * g[a]
        sum[a + 2] += f[a + 2] * g[a + 2] - montgomeryReduce(f[a + 3] * g[a + 3]) * zeta
        sum[a + 3] += f[a + 2] * g[a + 3] + f[a + 3] * g[a + 2]
    }
}

internal fun montgomeryReduce(f: IntArray) {
    for (i in f.indices) f[i] = montgomeryReduce(f[i])
}

/** Multiplies by 2^16, for coefficients between -q and q. */
internal fun toMontgomery(f: IntArray) {
    for (i in f.indices) f[i] = montgomeryReduce(f[i] * R_SQUARED)
}

/**
 * SampleNTT (FIPS 203 Algorithm 7): an entry of the matrix Â from the 34 bytes of [seed]. It draws until it has 256
 * coefficients, without a limit, as appendix B recommends. Not in constant time, since seed and matrix are public.
 */
internal fun sampleNtt(shake128: KeccakSponge, seed: ByteArray, block: ByteArray, into: IntArray) {
    shake128.absorb(seed)
    var count = 0
    while (count < N) {
        shake128.squeeze(block)
        var i = 0
        while (i < block.size && count < N) {
            val middle = block[i + 1].toInt() and 0xFF
            val first = (block[i].toInt() and 0xFF) or ((middle and 0x0F) shl 8)
            val second = (middle ushr 4) or ((block[i + 2].toInt() and 0xFF) shl 4)
            if (first < Q) into[count++] = first
            if (second < Q && count < N) into[count++] = second
            i += 3
        }
    }
    shake128.wipe()
}

/** SamplePolyCBD (FIPS 203 Algorithm 8) from `64 * eta` bytes, for an [eta] of 2 or 3. */
internal fun sampleCentredBinomial(eta: Int, bytes: ByteArray, into: IntArray) {
    if (eta == 2) {
        for (i in 0 until N / 8) {
            val bits = byte(bytes, 4 * i) or (byte(bytes, 4 * i + 1) shl 8) or (byte(bytes, 4 * i + 2) shl 16) or
                (byte(bytes, 4 * i + 3) shl 24)
            // The sums of two bits each, for all 16 pairs at once.
            val sums = (bits and 0x55555555) + ((bits ushr 1) and 0x55555555)
            for (j in 0 until 8) into[8 * i + j] = ((sums ushr (4 * j)) and 3) - ((sums ushr (4 * j + 2)) and 3)
        }
    } else {
        for (i in 0 until N / 4) {
            val bits = byte(bytes, 3 * i) or (byte(bytes, 3 * i + 1) shl 8) or (byte(bytes, 3 * i + 2) shl 16)
            val sums = (bits and 0x249249) + ((bits ushr 1) and 0x249249) + ((bits ushr 2) and 0x249249)
            for (j in 0 until 4) into[4 * i + j] = ((sums ushr (6 * j)) and 7) - ((sums ushr (6 * j + 3)) and 7)
        }
    }
}

private fun byte(bytes: ByteArray, index: Int): Int = bytes[index].toInt() and 0xFF

/**
 * Compress_d of FIPS 203 §4.2.1 for a canonical [x] and a [d] of 1, 4, 5, 10 or 11: `round(2^d / q * x) mod 2^d`.
 *
 * Without a division, since the time of one depends on its operands and [x] is secret when a message is decrypted: the
 * KyberSlash attacks (Bernstein et al., 2024) got keys from that. A multiplication estimates the quotient, which one
 * step corrects. The tests compare every [x] with the definition.
 */
internal fun compress(x: Int, d: Int): Int {
    val scaled = (x shl d) + Q / 2
    val estimate = ((scaled ushr 5) * 10079) ushr 20
    val rest = scaled - estimate * Q
    return (estimate + ((Q - 1 - rest) ushr 31)) and ((1 shl d) - 1)
}

/** Decompress_d of FIPS 203 §4.2.1: `round(q / 2^d * y)`. */
internal fun decompress(y: Int, d: Int): Int = (y * Q + (1 shl (d - 1))) shr d

/**
 * Adds Decompress_1(ByteDecode_1([message])) to [f] (FIPS 203 Algorithm 14, line 20): 1665 for every bit that is one.
 *
 * Two bits share one multiplication. For a single bit, compilers replace the product, or a mask made of the bit, by a
 * test of it, and turned the reference implementation into one that branches on the secret ("Clangover", 2024).
 */
internal fun addMessage(message: ByteArray, f: IntArray) {
    for (i in message.indices) {
        val bits = message[i].toInt()
        for (j in 0 until 4) {
            val pair = (((bits ushr j) and 1) or (((bits ushr (j + 4)) and 1) shl 16)) * decompress(1, 1)
            f[8 * i + j] += pair and 0xFFFF
            f[8 * i + j + 4] += pair ushr 16
        }
    }
}
