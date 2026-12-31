package dev.kcoap.crypto

/**
 * Keccak-f[1600] (FIPS 202 §3.3) on lanes of two `Int` halves: lane A[x, y] is word `2 * (x + 5 * y)` of [state], its
 * low half, and the word after it, its high half.
 *
 * Halves because a 64-bit `Long` is an object or a BigInt in JavaScript, where they are about 15 times faster; on the
 * JVM and as native code they cost a factor of two to three. Unrolled because the walk over the lanes, written as a
 * loop, costs more than the arithmetic. In the names, `h` and `l` are the high and the low half; `c` and `d` are the
 * column parities of θ, and `b` is the state after ρ and π. A rotation by 32 or more swaps the halves first.
 */
internal fun keccakF1600(state: IntArray) {
    var l0 = state[0]
    var h0 = state[1]
    var l1 = state[2]
    var h1 = state[3]
    var l2 = state[4]
    var h2 = state[5]
    var l3 = state[6]
    var h3 = state[7]
    var l4 = state[8]
    var h4 = state[9]
    var l5 = state[10]
    var h5 = state[11]
    var l6 = state[12]
    var h6 = state[13]
    var l7 = state[14]
    var h7 = state[15]
    var l8 = state[16]
    var h8 = state[17]
    var l9 = state[18]
    var h9 = state[19]
    var l10 = state[20]
    var h10 = state[21]
    var l11 = state[22]
    var h11 = state[23]
    var l12 = state[24]
    var h12 = state[25]
    var l13 = state[26]
    var h13 = state[27]
    var l14 = state[28]
    var h14 = state[29]
    var l15 = state[30]
    var h15 = state[31]
    var l16 = state[32]
    var h16 = state[33]
    var l17 = state[34]
    var h17 = state[35]
    var l18 = state[36]
    var h18 = state[37]
    var l19 = state[38]
    var h19 = state[39]
    var l20 = state[40]
    var h20 = state[41]
    var l21 = state[42]
    var h21 = state[43]
    var l22 = state[44]
    var h22 = state[45]
    var l23 = state[46]
    var h23 = state[47]
    var l24 = state[48]
    var h24 = state[49]
    for (round in 0 until 24) {
        // θ: the parity of every column goes into its neighbours.
        val lc0 = l0 xor l5 xor l10 xor l15 xor l20
        val hc0 = h0 xor h5 xor h10 xor h15 xor h20
        val lc1 = l1 xor l6 xor l11 xor l16 xor l21
        val hc1 = h1 xor h6 xor h11 xor h16 xor h21
        val lc2 = l2 xor l7 xor l12 xor l17 xor l22
        val hc2 = h2 xor h7 xor h12 xor h17 xor h22
        val lc3 = l3 xor l8 xor l13 xor l18 xor l23
        val hc3 = h3 xor h8 xor h13 xor h18 xor h23
        val lc4 = l4 xor l9 xor l14 xor l19 xor l24
        val hc4 = h4 xor h9 xor h14 xor h19 xor h24
        val ld0 = lc4 xor ((lc1 shl 1) or (hc1 ushr 31))
        val hd0 = hc4 xor ((hc1 shl 1) or (lc1 ushr 31))
        val ld1 = lc0 xor ((lc2 shl 1) or (hc2 ushr 31))
        val hd1 = hc0 xor ((hc2 shl 1) or (lc2 ushr 31))
        val ld2 = lc1 xor ((lc3 shl 1) or (hc3 ushr 31))
        val hd2 = hc1 xor ((hc3 shl 1) or (lc3 ushr 31))
        val ld3 = lc2 xor ((lc4 shl 1) or (hc4 ushr 31))
        val hd3 = hc2 xor ((hc4 shl 1) or (lc4 ushr 31))
        val ld4 = lc3 xor ((lc0 shl 1) or (hc0 ushr 31))
        val hd4 = hc3 xor ((hc0 shl 1) or (lc0 ushr 31))
        l0 = l0 xor ld0
        h0 = h0 xor hd0
        l1 = l1 xor ld1
        h1 = h1 xor hd1
        l2 = l2 xor ld2
        h2 = h2 xor hd2
        l3 = l3 xor ld3
        h3 = h3 xor hd3
        l4 = l4 xor ld4
        h4 = h4 xor hd4
        l5 = l5 xor ld0
        h5 = h5 xor hd0
        l6 = l6 xor ld1
        h6 = h6 xor hd1
        l7 = l7 xor ld2
        h7 = h7 xor hd2
        l8 = l8 xor ld3
        h8 = h8 xor hd3
        l9 = l9 xor ld4
        h9 = h9 xor hd4
        l10 = l10 xor ld0
        h10 = h10 xor hd0
        l11 = l11 xor ld1
        h11 = h11 xor hd1
        l12 = l12 xor ld2
        h12 = h12 xor hd2
        l13 = l13 xor ld3
        h13 = h13 xor hd3
        l14 = l14 xor ld4
        h14 = h14 xor hd4
        l15 = l15 xor ld0
        h15 = h15 xor hd0
        l16 = l16 xor ld1
        h16 = h16 xor hd1
        l17 = l17 xor ld2
        h17 = h17 xor hd2
        l18 = l18 xor ld3
        h18 = h18 xor hd3
        l19 = l19 xor ld4
        h19 = h19 xor hd4
        l20 = l20 xor ld0
        h20 = h20 xor hd0
        l21 = l21 xor ld1
        h21 = h21 xor hd1
        l22 = l22 xor ld2
        h22 = h22 xor hd2
        l23 = l23 xor ld3
        h23 = h23 xor hd3
        l24 = l24 xor ld4
        h24 = h24 xor hd4
        // ρ and π: every lane is rotated and moves to its new place.
        val lb0 = l0
        val hb0 = h0
        val lb1 = (h6 shl 12) or (l6 ushr 20)
        val hb1 = (l6 shl 12) or (h6 ushr 20)
        val lb2 = (h12 shl 11) or (l12 ushr 21)
        val hb2 = (l12 shl 11) or (h12 ushr 21)
        val lb3 = (l18 shl 21) or (h18 ushr 11)
        val hb3 = (h18 shl 21) or (l18 ushr 11)
        val lb4 = (l24 shl 14) or (h24 ushr 18)
        val hb4 = (h24 shl 14) or (l24 ushr 18)
        val lb5 = (l3 shl 28) or (h3 ushr 4)
        val hb5 = (h3 shl 28) or (l3 ushr 4)
        val lb6 = (l9 shl 20) or (h9 ushr 12)
        val hb6 = (h9 shl 20) or (l9 ushr 12)
        val lb7 = (l10 shl 3) or (h10 ushr 29)
        val hb7 = (h10 shl 3) or (l10 ushr 29)
        val lb8 = (h16 shl 13) or (l16 ushr 19)
        val hb8 = (l16 shl 13) or (h16 ushr 19)
        val lb9 = (h22 shl 29) or (l22 ushr 3)
        val hb9 = (l22 shl 29) or (h22 ushr 3)
        val lb10 = (l1 shl 1) or (h1 ushr 31)
        val hb10 = (h1 shl 1) or (l1 ushr 31)
        val lb11 = (l7 shl 6) or (h7 ushr 26)
        val hb11 = (h7 shl 6) or (l7 ushr 26)
        val lb12 = (l13 shl 25) or (h13 ushr 7)
        val hb12 = (h13 shl 25) or (l13 ushr 7)
        val lb13 = (l19 shl 8) or (h19 ushr 24)
        val hb13 = (h19 shl 8) or (l19 ushr 24)
        val lb14 = (l20 shl 18) or (h20 ushr 14)
        val hb14 = (h20 shl 18) or (l20 ushr 14)
        val lb15 = (l4 shl 27) or (h4 ushr 5)
        val hb15 = (h4 shl 27) or (l4 ushr 5)
        val lb16 = (h5 shl 4) or (l5 ushr 28)
        val hb16 = (l5 shl 4) or (h5 ushr 28)
        val lb17 = (l11 shl 10) or (h11 ushr 22)
        val hb17 = (h11 shl 10) or (l11 ushr 22)
        val lb18 = (l17 shl 15) or (h17 ushr 17)
        val hb18 = (h17 shl 15) or (l17 ushr 17)
        val lb19 = (h23 shl 24) or (l23 ushr 8)
        val hb19 = (l23 shl 24) or (h23 ushr 8)
        val lb20 = (h2 shl 30) or (l2 ushr 2)
        val hb20 = (l2 shl 30) or (h2 ushr 2)
        val lb21 = (h8 shl 23) or (l8 ushr 9)
        val hb21 = (l8 shl 23) or (h8 ushr 9)
        val lb22 = (h14 shl 7) or (l14 ushr 25)
        val hb22 = (l14 shl 7) or (h14 ushr 25)
        val lb23 = (h15 shl 9) or (l15 ushr 23)
        val hb23 = (l15 shl 9) or (h15 ushr 23)
        val lb24 = (l21 shl 2) or (h21 ushr 30)
        val hb24 = (h21 shl 2) or (l21 ushr 30)
        // χ: the only step that is not linear, along the rows.
        l0 = lb0 xor (lb1.inv() and lb2)
        h0 = hb0 xor (hb1.inv() and hb2)
        l1 = lb1 xor (lb2.inv() and lb3)
        h1 = hb1 xor (hb2.inv() and hb3)
        l2 = lb2 xor (lb3.inv() and lb4)
        h2 = hb2 xor (hb3.inv() and hb4)
        l3 = lb3 xor (lb4.inv() and lb0)
        h3 = hb3 xor (hb4.inv() and hb0)
        l4 = lb4 xor (lb0.inv() and lb1)
        h4 = hb4 xor (hb0.inv() and hb1)
        l5 = lb5 xor (lb6.inv() and lb7)
        h5 = hb5 xor (hb6.inv() and hb7)
        l6 = lb6 xor (lb7.inv() and lb8)
        h6 = hb6 xor (hb7.inv() and hb8)
        l7 = lb7 xor (lb8.inv() and lb9)
        h7 = hb7 xor (hb8.inv() and hb9)
        l8 = lb8 xor (lb9.inv() and lb5)
        h8 = hb8 xor (hb9.inv() and hb5)
        l9 = lb9 xor (lb5.inv() and lb6)
        h9 = hb9 xor (hb5.inv() and hb6)
        l10 = lb10 xor (lb11.inv() and lb12)
        h10 = hb10 xor (hb11.inv() and hb12)
        l11 = lb11 xor (lb12.inv() and lb13)
        h11 = hb11 xor (hb12.inv() and hb13)
        l12 = lb12 xor (lb13.inv() and lb14)
        h12 = hb12 xor (hb13.inv() and hb14)
        l13 = lb13 xor (lb14.inv() and lb10)
        h13 = hb13 xor (hb14.inv() and hb10)
        l14 = lb14 xor (lb10.inv() and lb11)
        h14 = hb14 xor (hb10.inv() and hb11)
        l15 = lb15 xor (lb16.inv() and lb17)
        h15 = hb15 xor (hb16.inv() and hb17)
        l16 = lb16 xor (lb17.inv() and lb18)
        h16 = hb16 xor (hb17.inv() and hb18)
        l17 = lb17 xor (lb18.inv() and lb19)
        h17 = hb17 xor (hb18.inv() and hb19)
        l18 = lb18 xor (lb19.inv() and lb15)
        h18 = hb18 xor (hb19.inv() and hb15)
        l19 = lb19 xor (lb15.inv() and lb16)
        h19 = hb19 xor (hb15.inv() and hb16)
        l20 = lb20 xor (lb21.inv() and lb22)
        h20 = hb20 xor (hb21.inv() and hb22)
        l21 = lb21 xor (lb22.inv() and lb23)
        h21 = hb21 xor (hb22.inv() and hb23)
        l22 = lb22 xor (lb23.inv() and lb24)
        h22 = hb22 xor (hb23.inv() and hb24)
        l23 = lb23 xor (lb24.inv() and lb20)
        h23 = hb23 xor (hb24.inv() and hb20)
        l24 = lb24 xor (lb20.inv() and lb21)
        h24 = hb24 xor (hb20.inv() and hb21)
        // ι: a constant of the round.
        l0 = l0 xor ROUND_CONSTANTS[2 * round]
        h0 = h0 xor ROUND_CONSTANTS[2 * round + 1]
    }
    state[0] = l0
    state[1] = h0
    state[2] = l1
    state[3] = h1
    state[4] = l2
    state[5] = h2
    state[6] = l3
    state[7] = h3
    state[8] = l4
    state[9] = h4
    state[10] = l5
    state[11] = h5
    state[12] = l6
    state[13] = h6
    state[14] = l7
    state[15] = h7
    state[16] = l8
    state[17] = h8
    state[18] = l9
    state[19] = h9
    state[20] = l10
    state[21] = h10
    state[22] = l11
    state[23] = h11
    state[24] = l12
    state[25] = h12
    state[26] = l13
    state[27] = h13
    state[28] = l14
    state[29] = h14
    state[30] = l15
    state[31] = h15
    state[32] = l16
    state[33] = h16
    state[34] = l17
    state[35] = h17
    state[36] = l18
    state[37] = h18
    state[38] = l19
    state[39] = h19
    state[40] = l20
    state[41] = h20
    state[42] = l21
    state[43] = h21
    state[44] = l22
    state[45] = h22
    state[46] = l23
    state[47] = h23
    state[48] = l24
    state[49] = h24
}

/** RC of FIPS 202 §3.2.5, the low half of each before the high one. */
private val ROUND_CONSTANTS = intArrayOf(
    0x00000001, 0x00000000, 0x00008082, 0x00000000,
    0x0000808A, 0x80000000.toInt(), 0x80008000.toInt(), 0x80000000.toInt(),
    0x0000808B, 0x00000000, 0x80000001.toInt(), 0x00000000,
    0x80008081.toInt(), 0x80000000.toInt(), 0x00008009, 0x80000000.toInt(),
    0x0000008A, 0x00000000, 0x00000088, 0x00000000,
    0x80008009.toInt(), 0x00000000, 0x8000000A.toInt(), 0x00000000,
    0x8000808B.toInt(), 0x00000000, 0x0000008B, 0x80000000.toInt(),
    0x00008089, 0x80000000.toInt(), 0x00008003, 0x80000000.toInt(),
    0x00008002, 0x80000000.toInt(), 0x00000080, 0x80000000.toInt(),
    0x0000800A, 0x00000000, 0x8000000A.toInt(), 0x80000000.toInt(),
    0x80008081.toInt(), 0x80000000.toInt(), 0x00008080, 0x80000000.toInt(),
    0x80000001.toInt(), 0x00000000, 0x80008008.toInt(), 0x80000000.toInt(),
)
