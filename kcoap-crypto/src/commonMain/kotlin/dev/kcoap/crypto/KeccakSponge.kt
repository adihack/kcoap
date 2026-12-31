package dev.kcoap.crypto

import dev.kcoap.common.InternalKcoapApi

/**
 * The sponge of SHA-3 and SHAKE (FIPS 202 §4) on bytes, for the kcoap modules that need more than [Shake256]: input in
 * pieces, and output of any length in pieces. ML-KEM and ML-DSA (FIPS 203, FIPS 204) expand their matrices that way.
 *
 * Input first, then output: [absorb] after [squeeze] fails until [wipe] starts over. Not safe for more than one thread.
 */
@InternalKcoapApi
public class KeccakSponge private constructor(private val rate: Int, private val suffix: Int) {
    private val state = IntArray(50)
    private var position = 0
    private var isSqueezing = false

    /** Adds [length] bytes of [data] from [offset] on to the input. */
    public fun absorb(data: ByteArray, offset: Int = 0, length: Int = data.size - offset) {
        requireRange(data, offset, length)
        check(!isSqueezing) { "The sponge gives output already" }
        for (i in offset until offset + length) {
            if (position == rate) nextBlock()
            xorByte(position++, data[i].toInt() and 0xFF)
        }
    }

    /** Adds the zeros that a block which has begun lacks, as `bytepad` does (SP 800-185 §2.3.3). */
    internal fun fillBlock() {
        position = rate
    }

    /** Writes the next [length] bytes of the output to [into] from [offset] on. */
    public fun squeeze(into: ByteArray, offset: Int = 0, length: Int = into.size - offset) {
        requireRange(into, offset, length)
        if (!isSqueezing) {
            if (position == rate) nextBlock()
            // The bits that tell the functions apart, and the padding pad10*1 (FIPS 202 §5.1, §6).
            xorByte(position, suffix)
            xorByte(rate - 1, 0x80)
            position = rate
            isSqueezing = true
        }
        for (i in offset until offset + length) {
            if (position == rate) nextBlock()
            into[i] = (state[position ushr 2] ushr (8 * (position and 3))).toByte()
            position++
        }
    }

    /** The next [length] bytes of the output. */
    public fun squeeze(length: Int): ByteArray = ByteArray(length).also { squeeze(it) }

    /** Overwrites the state, which holds what the input was, with zeros. The sponge is as new afterwards. */
    public fun wipe() {
        state.fill(0)
        position = 0
        isSqueezing = false
    }

    private fun nextBlock() {
        keccakF1600(state)
        position = 0
    }

    private fun xorByte(index: Int, value: Int) {
        state[index ushr 2] = state[index ushr 2] xor (value shl (8 * (index and 3)))
    }

    private fun requireRange(array: ByteArray, offset: Int, length: Int) {
        require(offset >= 0 && length >= 0 && length <= array.size - offset) {
            "Range $offset+$length outside ${array.size} bytes"
        }
    }

    @InternalKcoapApi
    public companion object {
        /** SHA3-256 or SHA3-512 (FIPS 202 §6.1), by the length of the digest in bytes, all of which [squeeze] reads. */
        public fun sha3(digestLength: Int): KeccakSponge {
            require(digestLength == 32 || digestLength == 64) { "No SHA-3 here with $digestLength bytes" }
            return KeccakSponge(rate = STATE_LENGTH - 2 * digestLength, suffix = 0x06)
        }

        /** SHAKE128 (FIPS 202 §6.2). */
        public fun shake128(): KeccakSponge = KeccakSponge(SHAKE128_RATE, SHAKE_SUFFIX)

        /** SHAKE256 (FIPS 202 §6.2). */
        public fun shake256(): KeccakSponge = KeccakSponge(SHAKE256_RATE, SHAKE_SUFFIX)

        /** cSHAKE256 (NIST SP 800-185 §3.3) of an input that starts with its padded prefix, as [Kmac256] writes it. */
        internal fun cshake256(): KeccakSponge = KeccakSponge(SHAKE256_RATE, CSHAKE_SUFFIX)

        /** The bytes that SHAKE128 absorbs or gives with one permutation. */
        public const val SHAKE128_RATE: Int = 168

        /** The same for SHAKE256. */
        public const val SHAKE256_RATE: Int = 136

        private const val STATE_LENGTH = 200
        private const val SHAKE_SUFFIX = 0x1F
        private const val CSHAKE_SUFFIX = 0x04
    }
}
