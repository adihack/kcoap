package dev.kcoap.crypto

import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.testsuite.CapabilityInvariant
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.providers.jdk.JDK
import java.security.NoSuchAlgorithmException
import java.security.Provider
import java.security.ProviderException
import java.security.Security
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * The default backend on a JCA that lacks an engine, as Android 8 lacks ChaCha20-Poly1305, or whose engine fails.
 * cryptography-kotlin looks an engine up when it is first used, so what is missing shows only then.
 */
class MissingEngineTest {
    /** The installed providers without the engines [isHidden] names by service type and algorithm, or with failing ones. */
    private class PartialProvider(
        private val failures: AtomicInteger = AtomicInteger(0),
        private val failing: (type: String, algorithm: String) -> Boolean = { _, _ -> false },
        private val isHidden: (type: String, algorithm: String) -> Boolean = { _, _ -> false },
    ) : Provider("Partial", "1", "the installed providers with engines missing or failing") {
        override fun getService(type: String, algorithm: String): Service? {
            if (isHidden(type, algorithm)) return null
            if (failing(type, algorithm) && failures.getAndUpdate { if (it > 0) it - 1 else 0 } > 0) {
                throw ProviderException("device busy")
            }
            return Security.getProviders().firstNotNullOfOrNull { it.getService(type, algorithm) }
        }
    }

    private fun without(vararg engines: String): DefaultCryptoBackend = DefaultCryptoBackend(
        CryptographyProvider.JDK(PartialProvider { type, algorithm -> engines.any { it.equals("$type.$algorithm", ignoreCase = true) } }),
    )

    /** An engine that throws `ProviderException` for the first [times] lookups. */
    private fun failing(engine: String, times: Int): DefaultCryptoBackend = DefaultCryptoBackend(
        CryptographyProvider.JDK(
            PartialProvider(AtomicInteger(times), failing = { type, algorithm -> engine.equals("$type.$algorithm", ignoreCase = true) }),
        ),
    )

    /** ADR 0001: `supports` is false exactly when an operation throws [UnsupportedAlgorithmException], whatever is missing. */
    @Test
    fun theCapabilityContractHoldsWithAnyEngineMissing() = runTest {
        val engines = listOf(
            "Cipher.ChaCha20-Poly1305" to setOf(AeadAlgorithm.CHACHA20_POLY1305),
            "Cipher.AES/GCM/NoPadding" to setOf(AeadAlgorithm.A128GCM, AeadAlgorithm.A192GCM, AeadAlgorithm.A256GCM),
            "Cipher.AES" to AeadAlgorithm.entries.filter { it.isAesCcm }.toSet(),
            "Signature.EdDSA" to setOf(SignatureAlgorithm.EDDSA),
            "Signature.SHA256withECDSA" to setOf(SignatureAlgorithm.ES256),
            "KeyPairGenerator.EC" to
                setOf(KeyType.P256, KeyType.P384, SignatureAlgorithm.ES256, SignatureAlgorithm.ES384),
            "KeyAgreement.XDH" to setOf(KeyType.X25519, KeyType.X448),
            "KeyAgreement.ECDH" to setOf(KeyType.P256, KeyType.P384),
            "Mac.HmacSHA384" to setOf(HashAlgorithm.SHA_384),
            "MessageDigest.SHA-384" to setOf(HashAlgorithm.SHA_384),
        )
        val complete = DefaultCryptoBackend().let { all -> CapabilityInvariant.questions.filter { ask(all, it) }.toSet() }
        for ((engine, lost) in engines) {
            val backend = without(engine)
            assertEquals(emptyList(), CapabilityInvariant.violations(backend).map { it.toString() }, "without $engine")
            val supported = CapabilityInvariant.questions.filter { ask(backend, it) }.toSet()
            assertEquals(lost, complete - supported, "what is gone without $engine")
        }
    }

    /** CR-2: neither a tampered message nor a forged signature is what a missing engine looks like. */
    @Test
    fun aMissingEngineIsNotReportedAsAForgery() = runTest {
        val whole = DefaultCryptoBackend()
        val key = ByteArray(32) { it.toByte() }
        val nonce = ByteArray(12) { it.toByte() }
        val sealed = whole.aead(AeadAlgorithm.CHACHA20_POLY1305, key).encrypt(nonce, ByteArray(5), ByteArray(0))
        val aead = without("Cipher.ChaCha20-Poly1305").aead(AeadAlgorithm.CHACHA20_POLY1305, key)
        assertUnsupported { aead.decrypt(nonce, sealed, ByteArray(0)) }
        assertUnsupported { aead.encrypt(nonce, ByteArray(5), ByteArray(0)) }

        val pair = whole.generateKeyPair(KeyType.ED25519)
        val signature = whole.sign(SignatureAlgorithm.EDDSA, pair.privateKey, byteArrayOf(1))
        val backend = without("Signature.EdDSA")
        assertUnsupported { backend.verify(SignatureAlgorithm.EDDSA, pair.publicKey, byteArrayOf(1), signature) }
        assertUnsupported { backend.sign(SignatureAlgorithm.EDDSA, pair.privateKey, byteArrayOf(1)) }
    }

    /** CR-5: the platform's own words, which may name the remedy, stay in the cause. */
    private suspend fun assertUnsupported(operation: suspend () -> Unit) {
        val e = assertFailsWith<UnsupportedAlgorithmException> { operation() }
        assertIs<NoSuchAlgorithmException>(generateSequence(e.cause) { it.cause }.last())
    }

    /** CR-5: one failure is not a missing algorithm: the caller sees it, and the next attempt works. */
    @Test
    fun aFailureThatPassesIsNotRememberedAsAMissingAlgorithm() = runTest {
        val generator = failing("KeyPairGenerator.X25519", times = 1)
        assertTrue(generator.supports(KeyType.X25519))
        assertEquals(KeyType.X25519, generator.generateKeyPair(KeyType.X25519).type)

        val busy = failing("KeyPairGenerator.X25519", times = 1)
        assertFailsWith<ProviderException> { busy.generateKeyPair(KeyType.X25519) }
        assertEquals(KeyType.X25519, busy.generateKeyPair(KeyType.X25519).type)
    }

    /** `verify` has no room for a reason, so a platform that fails once must not make a valid signature a forgery. */
    @Test
    fun aFailureThatPassesDoesNotForgeASignature() = runTest {
        val whole = DefaultCryptoBackend()
        val pair = whole.generateKeyPair(KeyType.ED25519)
        val message = byteArrayOf(1)
        val signature = whole.sign(SignatureAlgorithm.EDDSA, pair.privateKey, message)
        val forged = signature.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        suspend fun verifiesWhenBusyOnce(signature: ByteArray): Boolean =
            failing("Signature.EdDSA", times = 1).verify(SignatureAlgorithm.EDDSA, pair.publicKey, message, signature)

        assertTrue(verifiesWhenBusyOnce(signature))
        assertFalse(verifiesWhenBusyOnce(forged))
    }

    /** A pair that could not be checked is refused, and the platform's reason says that the pair may be a good one. */
    @Test
    fun anImportThePlatformFailsAtKeepsTheReason() = runTest {
        val pair = DefaultCryptoBackend().generateKeyPair(KeyType.ED25519)
        val raw = (pair.privateKey as SoftwarePrivateKey).encoded()
        val busy = failing("Signature.EdDSA", times = 1)
        suspend fun import(): KeyPair = busy.importKeyPair(KeyType.ED25519, raw, pair.publicKey)

        val refused = assertFailsWith<IllegalArgumentException> { import() }

        assertEquals("device busy", assertIs<ProviderException>(refused.cause).message)
        assertContentEquals(pair.publicKey, import().publicKey)
    }

    @Test
    fun aFailureThatStaysIsAMissingAlgorithmWithItsCause() = runTest {
        val backend = failing("KeyPairGenerator.X25519", times = Int.MAX_VALUE)
        assertFalse(backend.supports(KeyType.X25519))
        val e = assertFailsWith<UnsupportedAlgorithmException> { backend.generateKeyPair(KeyType.X25519) }
        assertEquals("device busy", assertIs<ProviderException>(e.cause).message)
        assertEquals("X25519", e.algorithm)
    }

    /** Where a platform lacks ECDSA, a P-256 pair is still checked, by an agreement. */
    @Test
    fun aPairIsCheckedWithWhatThePlatformHas() = runTest {
        val backend = without("Signature.SHA256withECDSA")
        val pair = backend.generateKeyPair(KeyType.P256)
        val raw = (pair.privateKey as SoftwarePrivateKey).encoded()
        assertContentEquals(pair.publicKey, backend.importKeyPair(KeyType.P256, raw, pair.publicKey).publicKey)
        val other = backend.generateKeyPair(KeyType.P256).publicKey
        assertFailsWith<IllegalArgumentException> { backend.importKeyPair(KeyType.P256, raw, other) }

        val withoutEdDsa = without("Signature.EdDSA")
        val ed = withoutEdDsa.generateKeyPair(KeyType.ED25519)
        assertUnsupported {
            withoutEdDsa.importKeyPair(KeyType.ED25519, (ed.privateKey as SoftwarePrivateKey).encoded(), ed.publicKey)
        }
    }

    /** CR-4: a message that does not verify stays an authentication failure, with what the platform said. */
    @Test
    fun aForgeryKeepsThePlatformsReason() = runTest {
        val aead = DefaultCryptoBackend().aead(AeadAlgorithm.A128GCM, ByteArray(16))
        val nonce = ByteArray(12)
        val sealed = aead.encrypt(nonce, ByteArray(5), ByteArray(0)).also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertNotNull(assertFailsWith<AeadAuthenticationException> { aead.decrypt(nonce, sealed, ByteArray(0)) }.cause)
    }

    /** A refusal of the platform that is no missing engine passes unchanged: JCE wants a new nonce per encryption. */
    @Test
    fun aRepeatedNonceIsThePlatformsOwnComplaint() = runTest {
        val aead = DefaultCryptoBackend().aead(AeadAlgorithm.A128GCM, ByteArray(16) { 9 })
        val nonce = ByteArray(12)
        val first = aead.encrypt(nonce, ByteArray(5), ByteArray(0))
        val second = try {
            aead.encrypt(nonce, ByteArray(5), ByteArray(0))
        } catch (e: Exception) {
            assertFalse(e is UnsupportedAlgorithmException, "$e")
            first
        }
        assertContentEquals(first, second)
    }

    private suspend fun ask(backend: CryptoBackend, question: Enum<*>): Boolean = when (question) {
        is AeadAlgorithm -> backend.supports(question)
        is KeyType -> backend.supports(question)
        is SignatureAlgorithm -> backend.supports(question)
        is KemAlgorithm -> backend.supports(question)
        is HashAlgorithm -> backend.supports(question)
        else -> error("$question")
    }
}
