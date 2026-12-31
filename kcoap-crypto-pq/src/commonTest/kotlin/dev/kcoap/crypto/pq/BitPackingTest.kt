package dev.kcoap.crypto.pq

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

class BitPackingTest {
    /** Every width of ML-KEM and ML-DSA, at an offset, against the bits one by one. */
    @Test
    fun coefficientsAreALittleEndianStringOfBits() {
        val random = Random(5)
        for (width in listOf(1, 3, 4, 5, 6, 10, 11, 12, 13, 18, 20)) {
            val coefficients = IntArray(N) { random.nextInt(1 shl width) }
            coefficients[0] = (1 shl width) - 1
            val bytes = ByteArray(32 * width + 5)

            packBits(coefficients, width, bytes, 2)

            for (bit in 0 until N * width) {
                val expected = (coefficients[bit / width] ushr (bit % width)) and 1
                assertEquals(expected, (bytes[2 + bit / 8].toInt() ushr (bit % 8)) and 1, "width $width, bit $bit")
            }
            assertContentEquals(ByteArray(2), bytes.copyOf(2), "before the string")
            assertContentEquals(ByteArray(3), bytes.copyOfRange(bytes.size - 3, bytes.size), "after the string")
            val decoded = IntArray(N)
            unpackBits(bytes, 2, width, decoded)
            assertContentEquals(coefficients, decoded, "width $width")
        }
    }
}
