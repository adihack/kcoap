package dev.kcoap.crypto

import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.testsuite.HostileInputConformanceTest

/** Wycheproof's cases, boundary lengths and unusable keys on every target's own cryptography (kcoap-crypto-testsuite). */
class DefaultCryptoBackendHostileInputTest : HostileInputConformanceTest() {
    override fun createBackend(): CryptoBackend = DefaultCryptoBackend()
}
