package dev.kcoap.crypto.pq

/*
 * The hint of an ML-DSA signature: k polynomials whose coefficients are 0 or 1, at most omega of them 1. It is encoded
 * as omega + k bytes, the positions of the ones followed by how many there are up to the end of each polynomial.
 */

/** HintBitPack (FIPS 204 Algorithm 20) into the last `omega + hints.size` bytes of [into]. */
internal fun packHints(hints: Array<IntArray>, omega: Int, into: ByteArray) {
    val offset = into.size - omega - hints.size
    var index = 0
    for (i in hints.indices) {
        for (j in 0 until N) if (hints[i][j] != 0) into[offset + index++] = j.toByte()
        into[offset + omega + i] = index.toByte()
    }
}

/**
 * HintBitUnpack (FIPS 204 Algorithm 21) of the last `omega + k` bytes of [from], or null when they are not what
 * [packHints] writes: a count that goes back or exceeds [omega], positions that do not rise, or a byte after the last
 * position that is not zero. Without these checks one signature would have several encodings.
 */
internal fun unpackHints(from: ByteArray, k: Int, omega: Int): Array<IntArray>? {
    val offset = from.size - omega - k
    val hints = Array(k) { IntArray(N) }
    var index = 0
    for (i in 0 until k) {
        val end = from[offset + omega + i].toInt() and 0xFF
        if (end < index || end > omega) return null
        var previous = -1
        while (index < end) {
            val position = from[offset + index++].toInt() and 0xFF
            if (position <= previous) return null
            hints[i][position] = 1
            previous = position
        }
    }
    while (index < omega) if (from[offset + index++] != 0.toByte()) return null
    return hints
}
