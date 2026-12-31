package dev.kcoap.crypto

/**
 * SHAKE256 (FIPS 202) in common code. No platform API offers it everywhere, and the post-quantum EDHOC
 * suites (draft-ietf-lake-pqsuites, libedhoc suite -24) use it as their hash.
 */
public object Shake256 {
    public fun digest(data: ByteArray, outputLength: Int): ByteArray =
        digest(KeccakSponge.shake256(), data, outputLength)

    /** With the [sponge] given, which a test can look at afterwards. */
    internal fun digest(sponge: KeccakSponge, data: ByteArray, outputLength: Int): ByteArray {
        try {
            sponge.absorb(data)
            return sponge.squeeze(outputLength)
        } finally {
            sponge.wipe()
        }
    }
}

/**
 * KMAC256 (NIST SP 800-185 §4). EDHOC uses it for EDHOC_Extract and EDHOC_Expand when the suite's
 * hash is SHAKE256 (RFC 9528 §4.1).
 */
public object Kmac256 {
    /**
     * @param key the KMAC key K.
     * @param data the input X.
     * @param outputLength L in bytes.
     * @param customization S, empty for EDHOC.
     */
    public fun compute(key: ByteArray, data: ByteArray, outputLength: Int, customization: ByteArray = ByteArray(0)): ByteArray =
        compute(KeccakSponge.cshake256(), key, data, outputLength, customization)

    /** With the [sponge] given, which a test can look at afterwards. */
    internal fun compute(
        sponge: KeccakSponge,
        key: ByteArray,
        data: ByteArray,
        outputLength: Int,
        customization: ByteArray,
    ): ByteArray {
        require(outputLength >= 0) { "Negative output length" }
        try {
            // cSHAKE256 prefix: bytepad(encode_string("KMAC") || encode_string(S), rate)
            sponge.absorbPadded(FUNCTION_NAME, customization)
            // KMAC input: bytepad(encode_string(K), rate) || X || right_encode(L)
            sponge.absorbPadded(key)
            sponge.absorb(data)
            sponge.absorb(rightEncode(8L * outputLength))
            return sponge.squeeze(outputLength)
        } finally {
            sponge.wipe()
        }
    }

    private val FUNCTION_NAME = "KMAC".encodeToByteArray()

    /** SP 800-185 §2.3.1: the byte count, then the value big-endian in that many bytes. */
    internal fun leftEncode(value: Long): ByteArray {
        val digits = bigEndianDigits(value)
        return byteArrayOf(digits.size.toByte()) + digits
    }

    internal fun rightEncode(value: Long): ByteArray {
        val digits = bigEndianDigits(value)
        return digits + byteArrayOf(digits.size.toByte())
    }

    private fun bigEndianDigits(value: Long): ByteArray {
        require(value >= 0) { "Negative length" }
        var count = 1
        while (count < 8 && (value ushr (8 * count)) != 0L) count++
        return ByteArray(count) { i -> (value ushr (8 * (count - 1 - i))).toByte() }
    }

    /** Absorbs `bytepad(encode_string(strings[0]) || ..., rate)` (SP 800-185 §2.3.2, §2.3.3), without copying a key. */
    private fun KeccakSponge.absorbPadded(vararg strings: ByteArray) {
        absorb(leftEncode(KeccakSponge.SHAKE256_RATE.toLong()))
        for (string in strings) {
            absorb(leftEncode(8L * string.size))
            absorb(string)
        }
        fillBlock()
    }
}
