package dev.kcoap.crypto.pq

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** HintBitPack and HintBitUnpack (FIPS 204 Algorithms 20 and 21), with an omega of 8 and three polynomials. */
class MlDsaHintsTest {
    private val hints = Array(3) { IntArray(N) }.also {
        it[0][0] = 1
        it[0][255] = 1
        it[2][7] = 1
        it[2][8] = 1
        it[2][200] = 1
    }
    private val packed = byteArrayOf(0, -1, 7, 8, -56, 0, 0, 0, 2, 2, 5)

    @Test
    fun packingIsPositionsAndCounts() {
        val signature = ByteArray(20) { 1 }
        packHints(hints, omega = 8, signature.also { it.fill(0, 9) })

        assertContentEquals(ByteArray(9) { 1 } + packed, signature)
        assertUnpacked(hints.map { it.toList() }, signature)
    }

    @Test
    fun noHintAndAllHintsAreFine() {
        val none = List(N) { 0 }
        assertUnpacked(listOf(none, none, none), ByteArray(11))
        val full = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 8)
        assertUnpacked(listOf(none, none, List(N) { if (it in 1..8) 1 else 0 }), full)
    }

    /** One hint has one encoding. If others were taken, anybody could change a signature that stays valid. */
    @Test
    fun everyOtherEncodingIsRefused() {
        assertRefused(0 to -1, 1 to 0) // positions in another order
        assertRefused(2 to 8) // a position twice
        assertRefused(5 to 1) // a byte after the last position
        assertRefused(7 to 1)
        assertRefused(8 to 6) // a count that goes back
        assertRefused(10 to 4) // positions that no polynomial counts
        assertRefused(10 to 9) // more than omega
        assertRefused(10 to -1)
        assertRefused(8 to 9, 9 to 9, 10 to 9)
    }

    private fun assertUnpacked(expected: List<List<Int>>, from: ByteArray) {
        val unpacked = Array(3) { IntArray(N) }
        assertTrue(unpackHints(from, omega = 8, unpacked))
        assertEquals(expected, unpacked.map { it.toList() })
    }

    private fun assertRefused(vararg changes: Pair<Int, Int>) {
        val changed = packed.copyOf()
        for ((index, value) in changes) changed[index] = value.toByte()
        assertFalse(unpackHints(changed, omega = 8, Array(3) { IntArray(N) }), changes.joinToString())
    }
}
