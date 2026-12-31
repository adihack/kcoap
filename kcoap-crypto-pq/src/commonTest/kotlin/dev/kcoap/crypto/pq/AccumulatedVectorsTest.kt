package dev.kcoap.crypto.pq

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals

/** The first 100 rounds of the accumulated vectors, on every target. */
class AccumulatedVectorsTest {
    @Test
    fun mlKem() = runTest {
        for ((algorithm, digest) in ML_KEM_AFTER_100_ROUNDS) {
            assertEquals(digest, accumulateMlKem(algorithm, rounds = 100, ::PostQuantumCryptoBackend), "$algorithm")
        }
    }

    @Test
    fun mlDsa() = runTest {
        for ((algorithm, digest) in ML_DSA_AFTER_100_ROUNDS) {
            assertEquals(digest, accumulateMlDsa(algorithm, rounds = 100, ::PostQuantumCryptoBackend), "$algorithm")
        }
    }
}
