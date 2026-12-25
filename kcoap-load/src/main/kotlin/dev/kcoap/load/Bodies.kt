package dev.kcoap.load

/**
 * Bodies that say what they are: every eight bytes follow from a seed and their place, so a body that lost, repeated or
 * swapped a block, or that answers another request, differs from the one its seed gives.
 */
object Bodies {
    fun of(seed: Long, size: Int): ByteArray {
        val body = ByteArray(size)
        var offset = 0
        while (offset < size) {
            var word = mix(seed + GOLDEN * (offset / 8 + 1))
            repeat(minOf(8, size - offset)) {
                body[offset++] = word.toByte()
                word = word ushr 8
            }
        }
        return body
    }

    /** What is wrong with [body] as the one of [seed] and [size], or null. */
    fun problem(body: ByteArray, seed: Long, size: Int): String? {
        val expected = of(seed, size)
        if (body.contentEquals(expected)) return null
        if (body.size != size) return "${body.size} bytes instead of $size"
        val first = body.indices.first { body[it] != expected[it] }
        return "differs from byte $first of $size on"
    }

    /** The finalizer of SplitMix64: every bit of the seed changes about half of the word. */
    private fun mix(value: Long): Long {
        var z = value
        z = (z xor (z ushr 30)) * -0x40a7b892e31b1a47L
        z = (z xor (z ushr 27)) * -0x6b2fb644ecceee15L
        return z xor (z ushr 31)
    }

    private const val GOLDEN = -0x61c8864680b583ebL
}
