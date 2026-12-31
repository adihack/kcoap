package dev.kcoap.cbor

/**
 * Compares two encodings, the bytes of [a] from [aStart] until [aEnd] and those of [b] from [bStart] until [bEnd], in
 * bytewise lexicographic order (RFC 8949 §4.2.1).
 */
internal fun compareEncodings(a: ByteArray, aStart: Int, aEnd: Int, b: ByteArray, bStart: Int, bEnd: Int): Int {
    for (i in 0 until minOf(aEnd - aStart, bEnd - bStart)) {
        val difference = (a[aStart + i].toInt() and 0xFF) - (b[bStart + i].toInt() and 0xFF)
        if (difference != 0) return difference
    }
    return (aEnd - aStart) - (bEnd - bStart)
}

/**
 * Whether the bytes of [data] from [start] until [end] are UTF-8 (RFC 3629 §4). It answers without building the
 * string, so an item can be checked and skipped at no cost in memory.
 */
internal fun isUtf8(data: ByteArray, start: Int, end: Int): Boolean {
    var position = start
    while (position < end) {
        val lead = data[position++].toInt() and 0xFF
        if (lead < 0x80) continue
        val continuationBytes = when (lead) {
            in 0xC2..0xDF -> 1
            in 0xE0..0xEF -> 2
            in 0xF0..0xF4 -> 3
            else -> return false
        }
        if (end - position < continuationBytes) return false
        // The first continuation byte has a narrower range after these leads, which rules out longer encodings than
        // needed, surrogates and code points above U+10FFFF.
        var lowest = if (lead == 0xE0) 0xA0 else if (lead == 0xF0) 0x90 else 0x80
        var highest = if (lead == 0xED) 0x9F else if (lead == 0xF4) 0x8F else 0xBF
        repeat(continuationBytes) {
            val next = data[position++].toInt() and 0xFF
            if (next < lowest || next > highest) return false
            lowest = 0x80
            highest = 0xBF
        }
    }
    return true
}
