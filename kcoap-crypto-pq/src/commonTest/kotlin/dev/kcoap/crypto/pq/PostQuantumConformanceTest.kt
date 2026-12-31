package dev.kcoap.crypto.pq

import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.testsuite.CryptoBackendConformanceTest
import dev.kcoap.crypto.testsuite.HostileInputConformanceTest

/**
 * The backend keeps the capability contract on every target (kcoap-crypto-testsuite, ADR 0001): it answers yes for
 * ML-KEM and ML-DSA and runs them, and every other question is the classical backend's.
 */
class PostQuantumConformanceTest : CryptoBackendConformanceTest() {
    override fun createBackend(): CryptoBackend = PostQuantumCryptoBackend(DefaultCryptoBackend())
}

/** The decorator hands the classical algorithms on as they are: Wycheproof's cases and unusable keys included. */
class PostQuantumHostileInputTest : HostileInputConformanceTest() {
    override fun createBackend(): CryptoBackend = PostQuantumCryptoBackend(DefaultCryptoBackend())
}
