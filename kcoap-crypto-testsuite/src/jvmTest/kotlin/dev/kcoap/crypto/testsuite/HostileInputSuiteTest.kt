package dev.kcoap.crypto.testsuite

import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.SoftwarePrivateKey
import dev.kcoap.crypto.UnsupportedAlgorithmException
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertFailsWith

/**
 * [HostileInputConformanceTest] fails a backend that passes [CryptoBackendConformanceTest] and is still unsafe, one
 * fault at a time, and passes one that does less than the default one without being wrong. On the JVM for the reason
 * [ConformanceSuitesTest] gives.
 */
class HostileInputSuiteTest {
    @Test
    fun aSecretOfZerosIsNoticed() {
        val suite = suite(object : CryptoBackend by default {
            override suspend fun keyAgreement(privateKey: PrivateKey, peerPublicKey: ByteArray): ByteArray = try {
                default.keyAgreement(privateKey, peerPublicKey)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                ByteArray(privateKey.type.publicKeyLength)
            }
        })
        assertContains(failureOf { suite.wycheproofAgreementsMatchOrAreRefused() }, "ecdh_secp256r1_ecpoint tcId 332")
        assertContains(failureOf { suite.aPublicKeyThatIsNoneIsRefusedByEveryOperation() }, "keyAgreement: accepted")
    }

    @Test
    fun aKeyThatIsNoneReportedAsAForgeryIsNoticed() {
        val suite = suite(object : CryptoBackend by default {
            override suspend fun verify(algorithm: SignatureAlgorithm, publicKey: ByteArray, data: ByteArray, signature: ByteArray) =
                try {
                    default.verify(algorithm, publicKey, data, signature)
                } catch (_: IllegalArgumentException) {
                    false
                }
        })
        assertContains(failureOf { suite.aPublicKeyThatIsNoneIsRefusedByEveryOperation() }, "verify: accepted")
        suite.wycheproofSignaturesVerifyExactlyWhenValid()
    }

    @Test
    fun anImportThatChecksNothingIsNoticed() {
        val suite = suite(object : CryptoBackend by default {
            override suspend fun importKeyPair(type: KeyType, privateKey: ByteArray, publicKey: ByteArray): KeyPair {
                // What 0.1.0's default did.
                require(publicKey.size == type.publicKeyLength)
                return KeyPair(publicKey, SoftwarePrivateKey(type, privateKey))
            }
        })
        assertContains(failureOf { suite.importRefusesAKeyPairThatCannotWork() }, "a private key a byte too long: accepted")
    }

    @Test
    fun anAeadThatFailsAtABoundaryIsNoticed() {
        // Leaves the tag of an empty message unchecked, and cuts a length to the two bytes of its field.
        val suite = suite(object : CryptoBackend by default {
            override suspend fun aead(algorithm: AeadAlgorithm, key: ByteArray): Aead {
                val inner = default.aead(algorithm, key)
                return object : Aead by inner {
                    override suspend fun encrypt(nonce: ByteArray, plaintext: ByteArray, associatedData: ByteArray): ByteArray =
                        inner.encrypt(nonce, plaintext.copyOf(plaintext.size and 0xFFFF), associatedData)

                    override suspend fun decrypt(nonce: ByteArray, ciphertext: ByteArray, associatedData: ByteArray): ByteArray =
                        if (ciphertext.size == tagLength) ByteArray(0) else inner.decrypt(nonce, ciphertext, associatedData)
                }
            }
        })
        assertContains(failureOf { suite.wycheproofSealingsOpenExactlyWhenValid() }, "aes_ccm tcId 236: a wrong tag")
        assertContains(
            failureOf { suite.rfc3610Section2_1AMessageLongerThanItsLengthFieldIsRefused() },
            "a message of 65536 bytes: accepted",
        )
    }

    /** A key store: it imports nothing, and its platform has neither X25519 nor X448. */
    @Test
    fun aBackendWithFewerAlgorithmsAndNoImportPasses() {
        val missing = setOf(KeyType.X25519, KeyType.X448)
        val suite = suite(object : CryptoBackend by default {
            override suspend fun supports(type: KeyType): Boolean = type !in missing && default.supports(type)
            override suspend fun importKeyPair(type: KeyType, privateKey: ByteArray, publicKey: ByteArray): KeyPair =
                throw UnsupportedAlgorithmException("importing a $type key")
        })
        suite.wycheproofSealingsOpenExactlyWhenValid()
        suite.wycheproofSignaturesVerifyExactlyWhenValid()
        suite.wycheproofAgreementsMatchOrAreRefused()
        suite.aPublicKeyThatIsNoneIsRefusedByEveryOperation()
        suite.importRefusesAKeyPairThatCannotWork()
    }

    @Test
    fun theSuiteNeverPassesWithoutAnAead() {
        val suite = suite(object : CryptoBackend by default {
            override suspend fun supports(algorithm: AeadAlgorithm): Boolean = false
        })
        assertContains(failureOf { suite.wycheproofSealingsOpenExactlyWhenValid() }, "supports no AEAD of the vectors")
    }

    private val default = DefaultCryptoBackend()

    private fun suite(backend: CryptoBackend): HostileInputConformanceTest = object : HostileInputConformanceTest() {
        override fun createBackend(): CryptoBackend = backend
    }

    private fun failureOf(test: () -> Unit): String = assertFailsWith<AssertionError> { test() }.message.orEmpty()
}
