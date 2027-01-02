package dev.kcoap.crypto

import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.testsuite.CapabilityInvariant
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.providers.jdk.JDK
import java.security.Key
import java.security.KeyFactory
import java.security.KeyFactorySpi
import java.security.PrivateKey as JavaPrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.Security
import java.security.spec.InvalidKeySpecException
import java.security.spec.KeySpec
import java.security.spec.PKCS8EncodedKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

/**
 * The default backend on a platform that imports a P-256 or P-384 private key only with its public half, and only when
 * the curve is named once. Safari is one; here the JDK plays it, so that every run of the tests sees it.
 */
class PublicHalfNeededTest {
    private class PickyKeyFactory : KeyFactorySpi() {
        private val jdk = KeyFactory.getInstance("EC")

        override fun engineGeneratePrivate(spec: KeySpec): JavaPrivateKey {
            val encoded = (spec as? PKCS8EncodedKeySpec)?.encoded
            val isTaken = encoded != null && PUBLIC_HALVES.any { encoded.indexOf(it) > 0 }
            if (!isTaken) throw InvalidKeySpecException("Data provided to an operation does not meet requirements")
            return jdk.generatePrivate(spec)
        }

        override fun engineGeneratePublic(spec: KeySpec): PublicKey = jdk.generatePublic(spec)
        override fun <T : KeySpec> engineGetKeySpec(key: Key, type: Class<T>): T = jdk.getKeySpec(key, type)
        override fun engineTranslateKey(key: Key): Key = jdk.translateKey(key)

        private fun ByteArray.indexOf(part: ByteArray): Int =
            (0..size - part.size).firstOrNull { at -> part.indices.all { this[at + it] == part[it] } } ?: -1

        private companion object {
            /** The tag and length of the public half behind a private key of 32 or 48 bytes, with no parameters between. */
            val PUBLIC_HALVES = listOf("a14403420004", "a16403620004").map { it.hex() }
        }
    }

    /** The installed providers with an EC key factory like Safari's. */
    private object PickyProvider : Provider("Picky", "1", "an EC key factory like Safari's") {
        private fun readResolve(): Any = PickyProvider

        override fun getService(type: String, algorithm: String): Service? {
            if (type == "KeyFactory" && algorithm == "EC") {
                return object : Service(this, type, algorithm, PickyKeyFactory::class.java.name, null, null) {
                    override fun newInstance(parameter: Any?): Any = PickyKeyFactory()
                }
            }
            return Security.getProviders().firstNotNullOfOrNull { it.getService(type, algorithm) }
        }
    }

    private val backend = DefaultCryptoBackend(CryptographyProvider.JDK(PickyProvider))

    @Test
    fun theBackendDoesAllThatItSaysItDoes() = runTest {
        assertEquals(emptyList(), CapabilityInvariant.violations(backend).map { it.toString() })
        for (type in listOf(KeyType.P256, KeyType.P384)) assertTrue(backend.supports(type), type.name)
        for (algorithm in listOf(SignatureAlgorithm.ES256, SignatureAlgorithm.ES384)) {
            assertTrue(backend.supports(algorithm), algorithm.name)
        }
    }

    /** As an application does that stores its key and reads it back. */
    @Test
    fun aStoredKeyWorksAfterItsImport() = runTest {
        for (algorithm in listOf(SignatureAlgorithm.ES256, SignatureAlgorithm.ES384)) {
            val made = backend.generateKeyPair(algorithm.keyType)
            val stored = (made.privateKey as SoftwarePrivateKey).encoded()
            val key = backend.importKeyPair(algorithm.keyType, stored, made.publicKey)
            val signature = backend.sign(algorithm, key.privateKey, byteArrayOf(1))
            val isValid = DefaultCryptoBackend().verify(algorithm, made.publicKey, byteArrayOf(1), signature)
            assertTrue(isValid, algorithm.name)
            val peer = backend.generateKeyPair(algorithm.keyType)
            assertContentEquals(
                DefaultCryptoBackend().keyAgreement(made.privateKey, peer.publicKey),
                backend.keyAgreement(key.privateKey, peer.publicKey),
            )
        }
    }

    /** What the platform refuses for good is its failure, and no missing algorithm. */
    @Test
    fun aKeyWithoutItsPublicHalfIsThePlatformsComplaint() = runTest {
        val made = backend.generateKeyPair(KeyType.P256)
        val bare = SoftwarePrivateKey(KeyType.P256, (made.privateKey as SoftwarePrivateKey).encoded())
        val refused = assertFailsWith<Exception> { backend.sign(SignatureAlgorithm.ES256, bare, byteArrayOf(1)) }
        assertTrue(refused !is UnsupportedAlgorithmException, "$refused")
        assertContentEquals(
            backend.keyAgreement(made.privateKey, made.publicKey),
            backend.keyAgreement(SoftwarePrivateKey(KeyType.P256, bare.encoded(), made.publicKey), made.publicKey),
        )
    }
}
