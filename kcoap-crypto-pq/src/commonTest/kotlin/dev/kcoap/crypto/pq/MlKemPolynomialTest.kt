package dev.kcoap.crypto.pq

import dev.kcoap.common.toHex
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The arithmetic of ML-KEM against its definitions in FIPS 203, over whole ranges where they are small. */
class MlKemPolynomialTest {
    private val q = ML_KEM_Q
    private val random = Random(203)

    /** `round(2^d / q * x) mod 2^d`, halves rounded up, for all 3329 values and every width that ML-KEM uses. */
    @Test
    fun compressIsTheDefinitionForEveryValue() {
        for (d in listOf(1, 4, 5, 10, 11)) {
            for (x in 0 until q) {
                val expected = ((x shl (d + 1)) + q) / (2 * q) % (1 shl d)
                assertEquals(expected, compress(x, d), "d = $d, x = $x")
            }
        }
    }

    @Test
    fun decompressIsTheDefinitionForEveryValue() {
        for (d in listOf(1, 4, 5, 10, 11)) {
            for (y in 0 until (1 shl d)) {
                assertEquals((2 * q * y + (1 shl d)) / (1 shl (d + 1)), decompress(y, d), "d = $d, y = $y")
            }
        }
    }

    /** At the ends of the ranges their KDoc names, and at random points in between. */
    @Test
    fun reductionsStayInRange() {
        val limit = 31 * q
        for (value in -limit..limit) {
            val centred = barrettReduce(value)
            assertTrue(centred in -(q + 1) / 2..(q + 1) / 2, "Barrett of $value is $centred")
            assertEquals(value.mod(q), centred.mod(q))
            assertEquals(value.mod(q), canonical(value))
        }
        val largest = q shl 15
        val values = listOf(-largest + 1, largest - 1, 0, 1, -1) +
            List(10_000) { random.nextInt(-largest + 1, largest) }
        for (value in values) {
            val reduced = montgomeryReduce(value)
            assertTrue(reduced in -q + 1 until q, "Montgomery of $value is $reduced")
            assertEquals(value.mod(q), (reduced * 65536).mod(q))
        }
    }

    /** NTT, MultiplyNTTs and the inverse NTT multiply polynomials modulo X^256 + 1. */
    @Test
    fun nttProductIsTheProductOfThePolynomials() {
        val extreme = IntArray(N) { q - 1 }
        for ((f, g) in List(5) { randomPolynomial() to randomPolynomial() } + (extreme to extreme)) {
            val expected = schoolbookProduct(f, g, q)
            val (a, b) = f.copyOf().also { ntt(it) } to g.copyOf().also { ntt(it) }
            for (i in a.indices) a[i] = canonical(a[i])
            // Four times, as in a row of the largest matrix, so that the sum is as large as it gets.
            val sum = IntArray(N)
            repeat(4) { multiplyAndAdd(a, b, sum) }
            montgomeryReduce(sum)
            inverseNtt(sum)
            assertContentEquals(IntArray(N) { 4 * expected[it] % q }, IntArray(N) { canonical(sum[it]) })
        }
    }

    /** The sum of products of the largest coefficients that the KDoc allows does not leave the range of the reduction. */
    @Test
    fun fourProductsFitTheReduction() {
        val largest = (0 until 16).map { signs ->
            val g = IntArray(N) { if ((signs ushr (it % 4)) and 1 == 0) q / 2 + 1 else -(q / 2 + 1) }
            val sum = IntArray(N)
            repeat(4) { multiplyAndAdd(IntArray(N) { 4095 }, g, sum) }
            sum.maxOf { maxOf(it, -it) }
        }.max()
        assertTrue(largest < q shl 15, "$largest")
    }

    /** A bit string of FIPS 203 Algorithm 8, read bit by bit. */
    @Test
    fun centredBinomialSamplesAreTheDefinition() {
        for (eta in listOf(2, 3)) {
            val bytes = random.nextBytes(64 * eta)
            fun bit(i: Int) = (bytes[i / 8].toInt() ushr (i % 8)) and 1
            val expected = IntArray(N) { i ->
                (0 until eta).sumOf { bit(2 * i * eta + it) } - (0 until eta).sumOf { bit(2 * i * eta + eta + it) }
            }
            val actual = IntArray(N)
            sampleCentredBinomial(eta, bytes, actual)
            assertContentEquals(expected, actual, "eta = $eta")
        }
    }

    @Test
    fun aMessageComesBackFromItsPolynomial() {
        for (message in listOf(ByteArray(32), ByteArray(32) { -1 }, random.nextBytes(32), random.nextBytes(32))) {
            val f = IntArray(N) { 7 }
            addMessage(message, f)
            for (i in f.indices) {
                val bit = (message[i / 8].toInt() ushr (i % 8)) and 1
                assertEquals(7 + decompress(bit, 1), f[i], "coefficient $i")
            }
            val decoded = ByteArray(32)
            packBits(IntArray(N) { compress(f[it], 1) }, width = 1, decoded, 0)
            assertEquals(message.toHex(), decoded.toHex())
        }
    }

    private fun randomPolynomial() = IntArray(N) { random.nextInt(q) }
}

/** `f * g` modulo X^256 + 1 and [q], coefficient by coefficient. */
internal fun schoolbookProduct(f: IntArray, g: IntArray, q: Int): IntArray {
    val product = LongArray(N)
    for (i in 0 until N) {
        for (j in 0 until N) {
            val term = f[i].toLong() * g[j] % q
            if (i + j < N) product[i + j] += term else product[i + j - N] += q - term
        }
    }
    return IntArray(N) { (product[it] % q).toInt() }
}
