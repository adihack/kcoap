package dev.kcoap.crypto.pq

import dev.kcoap.crypto.KeccakSponge
import dev.kcoap.crypto.Shake256
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The arithmetic of ML-DSA against its definitions in FIPS 204, computed with Long and with real divisions. */
class MlDsaPolynomialTest {
    private val q = ML_DSA_Q
    private val random = Random(204)

    /**
     * Every 1009th value of the 8380417, and those around the ends of all the intervals the functions divide the range
     * into. DecompositionOfEveryValueTest goes through all of them on the JVM.
     */
    @Test
    fun decompositionsAreTheirDefinitions() {
        val values = (0 until q step 1009).toMutableSet()
        for (width in listOf(1 shl D, 2 * GAMMA2_32, 2 * GAMMA2_88)) {
            for (middle in 0..q step width / 2) values += (middle - 2..middle + 2).filter { it in 0 until q }
        }
        for (r in values) assertDecompositionOf(r)
    }

    @Test
    fun productsAreTheirDefinitions() {
        val edges = listOf(0, 1, 0xFFFF, 0x10000, q - 1, q, 2 * q, 17 * q, Int.MAX_VALUE, Int.MIN_VALUE, -1)
        val pairs = edges.flatMap { a -> edges.map { b -> a to b } } +
            List(10_000) { random.nextInt() to random.nextInt() }
        for ((a, b) in pairs) {
            assertEquals(((a.toUInt().toULong() * b.toUInt().toULong()) shr 32).toInt(), highProduct(a, b), "$a * $b")
        }
        // The largest that the NTT hands on: two factors of 17 q.
        val limit = 17 * q
        val factors = listOf(0 to 0, limit to limit, 0 to limit) +
            List(10_000) { random.nextInt(limit + 1) to random.nextInt(limit + 1) }
        for ((a, b) in factors) {
            val product = montgomeryProduct(a, b)
            assertTrue(product in 1 until 2 * q, "$a * $b gives $product")
            assertEquals(a.toLong() * b % q, (product.toLong() shl 32) % q, "$a * $b")
        }
    }

    @Test
    fun reductionsStayInRange() {
        for (value in listOf(0, 1, q - 1, q, q + 1, 2 * q - 1)) assertEquals(value % q, subtractQ(value))
        val multiples = (0..255).flatMap { listOf(it * q, it * q + 1, it * q + q - 1) }
        for (value in multiples + Int.MAX_VALUE + List(10_000) { random.nextInt(0, Int.MAX_VALUE) }) {
            assertEquals(value % q, canonicalOf(value), "$value")
        }
        for (value in listOf(-q / 2, -1, 0, 1, q / 2, q / 2 + 1, q - 1)) {
            assertEquals(if (value > q / 2) value - q else value, centred(value), "$value")
            assertEquals(value.mod(q), addQ(value), "$value")
        }
    }

    /** NTT, pointwise products and the inverse NTT multiply polynomials modulo X^256 + 1, the largest ones, too. */
    @Test
    fun nttProductIsTheProductOfThePolynomials() {
        val largest = IntArray(N) { q - 1 }
        val pairs = listOf(largest to largest) + List(5) { randomPolynomial() to randomPolynomial() }
        for ((f, g) in pairs) {
            val fHat = f.copyOf().also { mlDsaNtt(it) }
            val gHat = g.copyOf().also { mlDsaNtt(it) }
            assertTrue((fHat + gHat).all { it in 0 until 17 * q })
            val product = IntArray(N)

            multiplyNttAndAdd(fHat, gHat, product)
            mlDsaInverseNtt(product)

            assertContentEquals(schoolbookProduct(f, g, q), product)
        }
    }

    /** RejBoundedPoly as FIPS 204 Algorithm 31 writes it, with its branches, gives the same coefficients. */
    @Test
    fun smallCoefficientsAreThoseOfTheStandard() {
        for (eta in listOf(2, 4)) {
            repeat(50) { round ->
                val seed = random.nextBytes(66)
                val stream = Shake256.digest(seed, 4 * 136)
                val halves = stream.flatMap { listOf(it.toInt() and 0x0F, (it.toInt() shr 4) and 0x0F) }
                val expected = halves.mapNotNull { half ->
                    when {
                        eta == 2 && half < 15 -> 2 - half % 5
                        eta == 4 && half < 9 -> 4 - half
                        else -> null
                    }
                }
                val actual = IntArray(N)

                sampleBounded(eta, KeccakSponge.shake256(), seed, ByteArray(136), IntArray(N + 2 * 136), actual)

                assertEquals(expected.take(N), actual.map { centred(it) }, "eta $eta, round $round")
            }
        }
    }

    /** SampleInBall (FIPS 204 Algorithm 29): as many coefficients of 1 or -1 as the parameter set says. */
    @Test
    fun aChallengeHasTheWeightOfItsParameterSet() {
        for (tau in listOf(39, 49, 60)) {
            repeat(20) {
                val challenge = IntArray(N)
                val seed = random.nextBytes(32)
                sampleInBall(tau, KeccakSponge.shake256(), seed, ByteArray(CHALLENGE_BYTES), challenge)
                assertEquals(tau, challenge.count { it == 1 || it == q - 1 })
                assertEquals(N - tau, challenge.count { it == 0 })
            }
        }
    }

    /** The infinity norm must be less than the bound, on both sides of zero and at every place. */
    @Test
    fun theNormCheckIsExact() {
        for (index in listOf(0, 100, 255)) {
            for (sign in listOf(1, -1)) {
                val f = IntArray(N)
                f[index] = sign * 77
                assertTrue(excess(f, 78) >= 0)
                assertTrue(excess(f, 77) < 0)
            }
        }
    }

    private fun randomPolynomial() = IntArray(N) { random.nextInt(q) }
}

/** Power2Round, Decompose and UseHint (FIPS 204 Algorithms 35, 36 and 40) of [r], against the text of the standard. */
internal fun assertDecompositionOf(r: Int) {
    val low = centredModulo(r, 1 shl D)
    assertEqual((r - low) shr D, power2RoundHigh(r), r)
    for (gamma2 in GAMMAS) {
        var r0 = centredModulo(r, 2 * gamma2)
        var r1 = (r - r0) / (2 * gamma2)
        if (r - r0 == ML_DSA_Q - 1) {
            r1 = 0
            r0 -= 1
        }
        assertEqual(r1, highBits(r, gamma2), r)
        assertEqual(r0, lowBits(r, r1, gamma2), r)
        val m = (ML_DSA_Q - 1) / (2 * gamma2)
        assertEqual(r1, useHint(0, r, gamma2), r)
        assertEqual((if (r0 > 0) r1 + 1 else r1 - 1).mod(m), useHint(1, r, gamma2), r)
    }
}

private val GAMMAS = intArrayOf(GAMMA2_32, GAMMA2_88)

/** `r mod± a` (FIPS 204 §2.3): between -a/2, without it, and a/2. */
private fun centredModulo(r: Int, a: Int): Int = (r % a).let { if (it > a / 2) it - a else it }

/** assertEquals without boxing, for the test of all values. */
private fun assertEqual(expected: Int, actual: Int, r: Int) {
    if (expected != actual) throw AssertionError("r = $r gives $actual instead of $expected")
}
