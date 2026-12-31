package dev.kcoap.crypto.pq

import kotlin.test.Test

/** The rounding of ML-DSA, whose divisions are multiplications, for every value of a coefficient. */
class DecompositionOfEveryValueTest {
    @Test
    fun decompositionsAreTheirDefinitions() {
        for (r in 0 until ML_DSA_Q) assertDecompositionOf(r)
    }
}
