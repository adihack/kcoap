package dev.kcoap.crypto.bc

import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.testsuite.HostileInputConformanceTest

/** The decorator hands the classical algorithms on as they are: Wycheproof's cases and unusable keys included. */
class BouncyCastleHostileInputTest : HostileInputConformanceTest() {
    override fun createBackend(): CryptoBackend = BouncyCastleCryptoBackend(DefaultCryptoBackend())
}
