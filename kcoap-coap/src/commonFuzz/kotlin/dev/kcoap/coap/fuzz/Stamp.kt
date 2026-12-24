package dev.kcoap.coap.fuzz

import dev.kcoap.coap.CoapCode

/**
 * What the bodies of the fuzz tests are made of: chunks of [SIZE] bytes that each say which request they answer, which
 * request body that had, which revision of the resource they show, and which chunk they are. Every block of a transfer
 * holds whole chunks, so a single block tells whose it is, and a body put together from two of them gives itself away.
 */
class Stamp private constructor(
    /** Hash of the method, path and query of the request ([requestId]). */
    val request: Int,
    /** Hash of the request's body ([bodyId]). */
    val body: Int,
    val revision: Int,
    /** The number of the first chunk. */
    val index: Int,
    /** How many chunks there are. */
    val chunks: Int,
) {
    override fun toString(): String = "Stamp(request=${request.toUInt().toString(16)}, " +
        "body=${body.toUInt().toString(16)}, revision=$revision, chunks=$index..${index + chunks - 1})"

    companion object {
        /** The smallest block of RFC 7959, so that no block cuts a chunk. */
        const val SIZE: Int = 16

        fun requestId(method: CoapCode, path: String, query: List<String>): Int =
            hash("${method.value} $path?${query.joinToString("&")}".encodeToByteArray())

        fun bodyId(body: ByteArray): Int = hash(body)

        /** A body of [chunks] chunks. */
        fun body(request: Int, body: Int, revision: Int, chunks: Int): ByteArray {
            val bytes = ByteArray(chunks * SIZE)
            for (index in 0 until chunks) {
                bytes.putInt(index * SIZE, request)
                bytes.putInt(index * SIZE + 4, body)
                bytes.putInt(index * SIZE + 8, revision)
                bytes.putInt(index * SIZE + 12, index)
            }
            return bytes
        }

        /**
         * The stamp of [bytes].
         *
         * @throws FuzzViolation when they are not chunks of one body in their order.
         */
        fun read(bytes: ByteArray): Stamp {
            if (bytes.isEmpty() || bytes.size % SIZE != 0) throw FuzzViolation("${bytes.size} bytes are no stamped body")
            val first = Stamp(bytes.getInt(0), bytes.getInt(4), bytes.getInt(8), bytes.getInt(12), bytes.size / SIZE)
            for (chunk in 1 until first.chunks) {
                val at = chunk * SIZE
                val isNext = bytes.getInt(at) == first.request && bytes.getInt(at + 4) == first.body &&
                    bytes.getInt(at + 8) == first.revision && bytes.getInt(at + 12) == first.index + chunk
                if (!isNext) {
                    val other = Stamp(bytes.getInt(at), bytes.getInt(at + 4), bytes.getInt(at + 8), bytes.getInt(at + 12), 1)
                    throw FuzzViolation("a body made of two: $first, and at chunk $chunk $other")
                }
            }
            return first
        }

        /** FNV-1a. */
        private fun hash(bytes: ByteArray): Int =
            bytes.fold(0x811C9DC5.toInt()) { hash, byte -> (hash xor (byte.toInt() and 0xFF)) * 0x01000193 }

        private fun ByteArray.putInt(at: Int, value: Int) {
            for (i in 0..3) this[at + i] = (value ushr (24 - 8 * i)).toByte()
        }

        private fun ByteArray.getInt(at: Int): Int = (0..3).fold(0) { value, i -> value shl 8 or (this[at + i].toInt() and 0xFF) }
    }
}
