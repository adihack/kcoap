package dev.kcoap.crypto.pq

import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.testsuite.MlDsaConformanceTest
import dev.kcoap.crypto.testsuite.ScriptedRandom

/** The known answers of NIST and Wycheproof for ML-DSA (kcoap-crypto-testsuite), on every target. */
class MlDsaKnownAnswerTest : MlDsaConformanceTest() {
    override fun createBackend(): CryptoBackend = PostQuantumCryptoBackend(DefaultCryptoBackend())

    override fun createBackend(random: ScriptedRandom): CryptoBackend = backendDrawing(random::next)
}
