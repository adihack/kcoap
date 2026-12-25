package dev.kcoap.devicetests

import android.os.Build
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.bc.BouncyCastleCryptoBackend
import dev.kcoap.edhoc.CipherSuite
import dev.kcoap.edhoc.EdhocMethod
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * What `docs/platforms.md` says that Android's providers have: the other tests are skipped where they need an algorithm
 * that is not there, so one that goes missing has to fail here.
 */
class PlatformAlgorithmsTest {
    private val crypto = DefaultCryptoBackend()

    @Test
    fun theAlgorithmsOfThisApiLevelAreThere() = real {
        val chaCha = if (Build.VERSION.SDK_INT >= 29) setOf(AeadAlgorithm.CHACHA20_POLY1305) else emptySet()
        assertEquals(AeadAlgorithm.entries.toSet() - AeadAlgorithm.CHACHA20_POLY1305 + chaCha, AeadAlgorithm.entries.filter { crypto.supports(it) }.toSet())
        assertEquals(HashAlgorithm.entries.toSet(), HashAlgorithm.entries.filter { crypto.supports(it) }.toSet())
        assertEquals(setOf(SignatureAlgorithm.ES256, SignatureAlgorithm.ES384), SignatureAlgorithm.entries.filter { crypto.supports(it) }.toSet())
        assertEquals(setOf(KeyType.P256, KeyType.P384) + xdh, KeyType.entries.filter { crypto.supports(it) }.toSet())
    }

    /** RFC 9528 §3.6. Suites 0 and 1 have X25519 with EdDSA, 2 and 3 are P-256 with ES256, 24 is P-384 with ES384. */
    @Test
    fun theCipherSuitesWithP256AndP384Run() = real {
        val runnable = CipherSuite.registered.filter { it.isSupportedBy(crypto, EdhocMethod.SIGNATURE_SIGNATURE) }
        assertEquals(setOf(2, 3, 24), runnable.map { it.value }.toSet() - 6)
    }

    /** With Bouncy Castle, which adds what Android lacks: every suite but 25, whose Ed448 kcoap does not have. */
    @Test
    fun withBouncyCastleEverySuiteRuns() = real {
        val filled = BouncyCastleCryptoBackend(crypto)
        val runnable = CipherSuite.registered.filter { it.isSupportedBy(filled, EdhocMethod.SIGNATURE_SIGNATURE) }
        assertEquals(setOf(0, 1, 2, 3, 4, 5, 6, 24), runnable.map { it.value }.toSet())
        assertEquals(AeadAlgorithm.entries.toSet(), AeadAlgorithm.entries.filter { filled.supports(it) }.toSet())
    }

    // Conscrypt has X25519 at level 33 too, but under the name XDH, for which cryptography-kotlin does not ask.
    private val xdh: Set<KeyType> = if (Build.VERSION.SDK_INT >= 36) setOf(KeyType.X25519) else emptySet()
}
