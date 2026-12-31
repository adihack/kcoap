package dev.kcoap.crypto

import dev.kcoap.common.hexToBytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The points of low order of edwards25519 (RFC 8032 §5.1), of which there are eight. */
class Ed25519Test {
    private val p = "7f".hexToBytes() + ByteArray(30) { -1 } + "ed".hexToBytes()
    private val field = PrimeField(p)
    private val inversion = p.copyOf().also { it[31] = (it[31] - 2).toByte() }

    private fun number(value: Int) =
        field.fromBytes(ByteArray(30) + byteArrayOf((value shr 8).toByte(), value.toByte()))

    private fun divide(a: IntArray, b: IntArray) = field.multiply(a, field.power(b, inversion))

    // RFC 8032 §5.1: d = -121665 / 121666.
    private val d = run {
        val n = field.fromBytes(ByteArray(29) + "01db41".hexToBytes())
        field.negate(divide(n, field.add(n, field.one)))
    }

    /** The y of 2P for a point P with [y], from -x^2 + y^2 = 1 + d x^2 y^2. */
    private fun doubled(y: IntArray): IntArray {
        val yy = field.multiply(y, y)
        val xx = divide(field.subtract(yy, field.one), field.add(field.multiply(d, yy), field.one))
        val product = field.multiply(d, field.multiply(xx, yy))
        return divide(field.add(yy, xx), field.subtract(field.one, product))
    }

    /** The y-coordinates by the order of their points, found by going back from the identity. */
    private val lowOrder = mapOf(
        1 to listOf("0100000000000000000000000000000000000000000000000000000000000000"),
        2 to listOf("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        4 to listOf("0000000000000000000000000000000000000000000000000000000000000000"),
        8 to listOf(
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        ),
    )

    @Test
    fun everyPointOfLowOrderIsKnown() {
        for ((order, points) in lowOrder) {
            for (point in points) {
                var y = field.fromBytes(point.hexToBytes().reversedArray())
                var doublings = 0
                while (!field.isEqual(y, field.one)) {
                    y = doubled(y)
                    doublings++
                }
                assertEquals(order, 1 shl doublings, point)
                assertRecognized(point)
            }
        }
        // y + p for y = 0 and y = 1, the only ones of them that fit into 255 bits and are not reduced.
        for (point in listOf("ed", "ee")) assertRecognized(point + "ff".repeat(30) + "7f")
    }

    /** With either sign of x. */
    private fun assertRecognized(point: String) {
        val key = point.hexToBytes()
        assertTrue(isEd25519KeyOfLowOrder(key), point)
        key[31] = (key[31].toInt() or 0x80).toByte()
        assertTrue(isEd25519KeyOfLowOrder(key), "$point with the sign bit")
    }

    @Test
    fun otherKeysAreNot() {
        // RFC 8032 §7.1, TEST 1; the base point; y = 2.
        for (key in listOf(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "58" + "66".repeat(31),
            "02" + "00".repeat(31),
        )) {
            assertFalse(isEd25519KeyOfLowOrder(key.hexToBytes()), key)
        }
        assertFalse(isEd25519KeyOfLowOrder(ByteArray(0)))
        assertFalse(isEd25519KeyOfLowOrder(ByteArray(31)))
    }
}
