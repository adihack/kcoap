package dev.kcoap.crypto.bc

import dev.kcoap.common.hexToBytes
import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.UnsupportedAlgorithmException
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.testsuite.CryptoBackendConformanceTest
import dev.kcoap.crypto.testsuite.HostileInputConformanceTest
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

private val lacking = setOf<Any>(
    KeyType.X25519,
    KeyType.X448,
    KeyType.ED25519,
    SignatureAlgorithm.EDDSA,
    AeadAlgorithm.CHACHA20_POLY1305,
)

/** The default backend with what Android 8 and 9 have (docs/platforms.md): neither RFC 7748, RFC 8032 nor RFC 8439. */
private class LikeAndroid8(private val whole: CryptoBackend = DefaultCryptoBackend()) : CryptoBackend by whole {
    var questions = 0

    private fun <T : Enum<T>> T.orMissing(): T = also { if (it in lacking) throw UnsupportedAlgorithmException(name) }

    override suspend fun aead(algorithm: AeadAlgorithm, key: ByteArray): Aead = whole.aead(algorithm.orMissing(), key)
    override suspend fun generateKeyPair(type: KeyType): KeyPair = whole.generateKeyPair(type.orMissing())
    override suspend fun importKeyPair(type: KeyType, privateKey: ByteArray, publicKey: ByteArray): KeyPair =
        whole.importKeyPair(type.orMissing(), privateKey, publicKey)
    override suspend fun keyAgreement(privateKey: PrivateKey, peerPublicKey: ByteArray): ByteArray {
        privateKey.type.orMissing()
        return whole.keyAgreement(privateKey, peerPublicKey)
    }
    override suspend fun sign(algorithm: SignatureAlgorithm, privateKey: PrivateKey, data: ByteArray): ByteArray =
        whole.sign(algorithm.orMissing(), privateKey, data)
    override suspend fun verify(
        algorithm: SignatureAlgorithm,
        publicKey: ByteArray,
        data: ByteArray,
        signature: ByteArray,
    ): Boolean = whole.verify(algorithm.orMissing(), publicKey, data, signature)
    override suspend fun supports(algorithm: AeadAlgorithm): Boolean =
        (algorithm !in lacking && whole.supports(algorithm)).also { questions++ }
    override suspend fun supports(type: KeyType): Boolean =
        (type !in lacking && whole.supports(type)).also { questions++ }
    override suspend fun supports(algorithm: SignatureAlgorithm): Boolean =
        (algorithm !in lacking && whole.supports(algorithm)).also { questions++ }
}

/** The capability contract and the published answers, with what Bouncy Castle adds on Android. */
class ClassicalGapsConformanceTest : CryptoBackendConformanceTest() {
    override fun createBackend(): CryptoBackend = BouncyCastleCryptoBackend(LikeAndroid8())
}

/** Wycheproof's cases, keys that are none and messages of any length, with what Bouncy Castle adds on Android. */
class ClassicalGapsHostileInputTest : HostileInputConformanceTest() {
    override fun createBackend(): CryptoBackend = BouncyCastleCryptoBackend(LikeAndroid8())
}

/** X25519, Ed25519 and ChaCha20/Poly1305 where the classical backend has none, compared with the JDK's. */
class ClassicalGapsTest {
    private val jdk = DefaultCryptoBackend()
    private val classical = LikeAndroid8()
    private val filled = BouncyCastleCryptoBackend(classical)
    private val random = Random(7748)

    @Test
    fun whatTheClassicalBackendLacksIsThere() = runTest {
        assertFalse(classical.supports(KeyType.X25519) || classical.supports(KeyType.ED25519))
        assertTrue(filled.supports(KeyType.X25519) && filled.supports(KeyType.ED25519))
        assertTrue(filled.supports(SignatureAlgorithm.EDDSA) && filled.supports(AeadAlgorithm.CHACHA20_POLY1305))
        // No cipher suite that kcoap runs has it (RFC 9528 §3.6).
        assertFalse(filled.supports(KeyType.X448))
        assertFailsWith<UnsupportedAlgorithmException> { filled.generateKeyPair(KeyType.X448) }
    }

    @Test
    fun rfc7748Section6_1AgreementsAreThoseOfTheJdk() = runTest {
        repeat(20) {
            val ours = filled.generateKeyPair(KeyType.X25519)
            val theirs = jdk.generateKeyPair(KeyType.X25519)
            assertContentEquals(
                jdk.keyAgreement(theirs.privateKey, ours.publicKey),
                filled.keyAgreement(ours.privateKey, theirs.publicKey),
            )
        }
        val ours = filled.generateKeyPair(KeyType.X25519)
        assertFailsWith<IllegalArgumentException>("a low order") { filled.keyAgreement(ours.privateKey, ByteArray(32)) }
        assertFailsWith<IllegalArgumentException> { filled.keyAgreement(ours.privateKey, ByteArray(31)) }
    }

    /** Ed25519 draws nothing, so both sign alike. */
    @Test
    fun rfc8032Section5_1SignaturesAreThoseOfTheJdk() = runTest {
        repeat(20) { size ->
            val message = random.nextBytes(size * 7)
            val pair = filled.generateKeyPair(KeyType.ED25519)
            val signature = filled.sign(SignatureAlgorithm.EDDSA, pair.privateKey, message)
            assertContentEquals(jdk.sign(SignatureAlgorithm.EDDSA, pair.privateKey, message), signature)
            assertTrue(filled.verify(SignatureAlgorithm.EDDSA, pair.publicKey, message, signature))
            assertFalse(filled.verify(SignatureAlgorithm.EDDSA, pair.publicKey, message, signature.flipped(size)))
            assertFalse(filled.verify(SignatureAlgorithm.EDDSA, pair.publicKey, message, signature.copyOf(63)))
        }
        val x25519 = filled.generateKeyPair(KeyType.X25519)
        assertFailsWith<IllegalArgumentException> {
            filled.sign(SignatureAlgorithm.EDDSA, x25519.privateKey, ByteArray(1))
        }
        assertFailsWith<IllegalArgumentException> {
            filled.verify(SignatureAlgorithm.EDDSA, ByteArray(31), ByteArray(1), ByteArray(64))
        }
    }

    @Test
    fun rfc8439Section2_8SealingsAreThoseOfTheJdk() = runTest {
        repeat(20) { size ->
            val key = random.nextBytes(32)
            val nonce = random.nextBytes(12)
            val message = random.nextBytes(size * 11)
            val associatedData = random.nextBytes(size)
            val ours = filled.aead(AeadAlgorithm.CHACHA20_POLY1305, key.copyOf())
            val sealed = ours.encrypt(nonce, message, associatedData)
            val theirs = jdk.aead(AeadAlgorithm.CHACHA20_POLY1305, key.copyOf())
            assertContentEquals(theirs.encrypt(nonce, message, associatedData), sealed)
            assertContentEquals(message, ours.decrypt(nonce, sealed, associatedData))
        }
        assertFailsWith<IllegalArgumentException> { filled.aead(AeadAlgorithm.CHACHA20_POLY1305, ByteArray(16)) }
    }

    /** RFC 7748 §6.1 and RFC 8032 §7.1 (test 2): a pair is imported with both halves, which have to belong together. */
    @Test
    fun importedPairsHaveToBelongTogether() = runTest {
        val alice = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a".hexToBytes()
        val alicePublic = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a".hexToBytes()
        val signer = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb".hexToBytes()
        val signerPublic = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c".hexToBytes()
        assertContentEquals(alicePublic, filled.importKeyPair(KeyType.X25519, alice, alicePublic).publicKey)
        assertContentEquals(signerPublic, filled.importKeyPair(KeyType.ED25519, signer, signerPublic).publicKey)
        val mixed = listOf(
            Triple(KeyType.X25519, alice, signerPublic),
            Triple(KeyType.ED25519, signer, alicePublic),
        )
        for ((type, raw, other) in mixed) {
            assertFailsWith<IllegalArgumentException> { filled.importKeyPair(type, raw, other) }
            assertFailsWith<IllegalArgumentException> { filled.importKeyPair(type, raw.copyOf(31), other) }
        }
    }

    /** A backend that has them keeps them: a key in hardware is of no use to Bouncy Castle. It is asked once. */
    @Test
    fun whatTheClassicalBackendHasStaysThere() = runTest {
        val pair = filled.generateKeyPair(KeyType.X25519)
        val before = classical.questions
        repeat(3) { filled.keyAgreement(pair.privateKey, pair.publicKey) }
        assertEquals(before, classical.questions)

        var agreements = 0
        val counting = object : CryptoBackend by jdk {
            override suspend fun supports(type: KeyType): Boolean = true
            override suspend fun keyAgreement(privateKey: PrivateKey, peerPublicKey: ByteArray): ByteArray {
                agreements++
                return ByteArray(32)
            }
        }
        BouncyCastleCryptoBackend(counting).keyAgreement(pair.privateKey, pair.publicKey)
        assertEquals(1, agreements)
    }
}
