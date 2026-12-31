package dev.kcoap.crypto.pq

import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.testsuite.MlKemConformanceTest
import dev.kcoap.crypto.testsuite.ScriptedRandom

/** The known answers of NIST and Wycheproof for ML-KEM (kcoap-crypto-testsuite), on every target. */
class MlKemKnownAnswerTest : MlKemConformanceTest() {
    override fun createBackend(): CryptoBackend = PostQuantumCryptoBackend(DefaultCryptoBackend())

    override fun createBackend(random: ScriptedRandom): CryptoBackend = backendDrawing(random::next)
}
