package dev.kcoap.crypto.pq

import dev.kcoap.crypto.KemAlgorithm
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.bc.BouncyCastleCryptoBackend
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Timeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.minutes

/** The accumulated vectors over 10 000 rounds, and Bouncy Castle's answer to the 100 that run on every target. */
class AccumulatedVectorsJvmTest {
    @Test
    fun mlKem768() = runTest(timeout = 5.minutes) {
        val actual = accumulateMlKem(KemAlgorithm.ML_KEM_768, rounds = 10_000, ::PostQuantumCryptoBackend)
        assertEquals(ML_KEM_768_AFTER_10_000_ROUNDS, actual)
    }

    /** ML-DSA-44 only, which takes a third of a minute; with `-Pkcoap.fuzz=1`, as every night in CI, all three sets. */
    @Test
    @Timeout(15, unit = TimeUnit.MINUTES) // The build gives a test 5.
    fun mlDsa() = runTest(timeout = 15.minutes) {
        val isLong = System.getProperty("kcoap.fuzz") != null
        for ((algorithm, digest) in ML_DSA_AFTER_10_000_ROUNDS) {
            if (algorithm != SignatureAlgorithm.ML_DSA_44 && !isLong) continue
            assertEquals(digest, accumulateMlDsa(algorithm, rounds = 10_000, ::PostQuantumCryptoBackend), "$algorithm")
        }
    }

    @Test
    fun bouncyCastleGivesTheSameDigests() = runTest {
        for ((algorithm, digest) in ML_KEM_AFTER_100_ROUNDS) {
            assertEquals(digest, accumulateMlKem(algorithm, rounds = 100, ::BouncyCastleCryptoBackend), "$algorithm")
        }
        for ((algorithm, digest) in ML_DSA_AFTER_100_ROUNDS) {
            assertEquals(digest, accumulateMlDsa(algorithm, rounds = 100, ::BouncyCastleCryptoBackend), "$algorithm")
        }
    }
}
