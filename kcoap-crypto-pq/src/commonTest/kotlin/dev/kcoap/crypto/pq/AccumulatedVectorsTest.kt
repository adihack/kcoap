package dev.kcoap.crypto.pq

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.minutes

/**
 * The first 100 rounds of the accumulated vectors, on every target. A native debug build takes five seconds for ML-DSA on
 * a fast machine, so an emulated processor may need more than the minute that `runTest` allows.
 */
class AccumulatedVectorsTest {
    @Test
    fun mlKem() = runTest(timeout = 5.minutes) {
        for ((algorithm, digest) in ML_KEM_AFTER_100_ROUNDS) {
            assertEquals(digest, accumulateMlKem(algorithm, rounds = 100, ::PostQuantumCryptoBackend), "$algorithm")
        }
    }

    @Test
    fun mlDsa() = runTest(timeout = 5.minutes) {
        for ((algorithm, digest) in ML_DSA_AFTER_100_ROUNDS) {
            assertEquals(digest, accumulateMlDsa(algorithm, rounds = 100, ::PostQuantumCryptoBackend), "$algorithm")
        }
    }
}
