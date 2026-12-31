package dev.kcoap.crypto.pq

/*
 * ByteEncode_d and ByteDecode_d of FIPS 203 (Algorithms 5 and 6), which are SimpleBitPack and SimpleBitUnpack of
 * FIPS 204 (Algorithms 16 and 18): 256 numbers of the same width as one little-endian string of bits. What the loops do
 * depends on the width only, never on a number.
 */

/** Writes the coefficients of [from], each less than 2^[width], as `32 * width` bytes to [into] from [offset] on. */
internal fun packBits(from: IntArray, width: Int, into: ByteArray, offset: Int) {
    var buffer = 0
    var filled = 0
    var position = offset
    for (coefficient in from) {
        buffer = buffer or (coefficient shl filled)
        filled += width
        while (filled >= 8) {
            into[position++] = buffer.toByte()
            buffer = buffer ushr 8
            filled -= 8
        }
    }
}

/** Reads `32 * width` bytes of [from] from [offset] on into the coefficients of [into], each of [width] bits. */
internal fun unpackBits(from: ByteArray, offset: Int, width: Int, into: IntArray) {
    val mask = (1 shl width) - 1
    var buffer = 0
    var filled = 0
    var position = offset
    for (i in into.indices) {
        while (filled < width) {
            buffer = buffer or ((from[position++].toInt() and 0xFF) shl filled)
            filled += 8
        }
        into[i] = buffer and mask
        buffer = buffer ushr width
        filled -= width
    }
}
