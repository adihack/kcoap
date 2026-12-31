package dev.kcoap.crypto.pq

import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.AesBlockCipher
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.crypto.KemAlgorithm
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.UnsupportedAlgorithmException
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.testsuite.CapabilityInvariant
import dev.kcoap.testkit.Stress
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** What [PostQuantumCryptoBackend] does itself, what it leaves to the classical backend, and how it treats keys. */
class PostQuantumCryptoBackendTest {
    private val backend = PostQuantumCryptoBackend(DefaultCryptoBackend())
    private val data = "EDHOC message_2".encodeToByteArray()
    private val mlDsa = listOf(SignatureAlgorithm.ML_DSA_44, SignatureAlgorithm.ML_DSA_65, SignatureAlgorithm.ML_DSA_87)

    /** The post-quantum questions are answered without asking anybody; every other one is the classical backend's. */
    @Test
    fun supportsAnswersForWhatItAddsAndAsksTheClassicalBackendTheRest() = runTest {
        val asked = mutableListOf<Any>()
        val classical = object : CryptoBackend by SymmetricOnlyBackend() {
            override suspend fun supports(algorithm: AeadAlgorithm) = false.also { asked += algorithm }
            override suspend fun supports(type: KeyType) = false.also { asked += type }
            override suspend fun supports(algorithm: SignatureAlgorithm) = false.also { asked += algorithm }
            override suspend fun supports(algorithm: KemAlgorithm) = false.also { asked += algorithm }
            override suspend fun supports(algorithm: HashAlgorithm) = true.also { asked += algorithm }
        }
        val pq = PostQuantumCryptoBackend(classical)

        for (algorithm in KemAlgorithm.entries) {
            assertTrue(pq.supports(algorithm) && pq.supports(algorithm.keyType), algorithm.name)
        }
        for (algorithm in mlDsa) {
            assertTrue(pq.supports(algorithm) && pq.supports(algorithm.keyType), algorithm.name)
        }
        assertEquals(emptyList(), asked)

        assertFalse(pq.supports(KeyType.X25519))
        assertFalse(pq.supports(SignatureAlgorithm.EDDSA))
        assertFalse(pq.supports(AeadAlgorithm.A128GCM))
        assertTrue(pq.supports(HashAlgorithm.SHA_256))
        val rest = listOf<Any>(KeyType.X25519, SignatureAlgorithm.EDDSA, AeadAlgorithm.A128GCM, HashAlgorithm.SHA_256)
        assertEquals(rest, asked)
    }

    /** Delegation hands `supports` on, too: without the overrides the backend would deny what it adds. */
    @Test
    fun withoutItsSupportsOverridesTheBackendWouldBreakTheContract() = runTest {
        val violations = CapabilityInvariant.violations(WithoutSupportsOverrides(DefaultCryptoBackend()))

        val added = KemAlgorithm.entries + KemAlgorithm.entries.map { it.keyType } + mlDsa + mlDsa.map { it.keyType }
        assertEquals(added.toSet(), violations.map { it.question }.toSet(), violations.joinToString("\n"))
        assertTrue(violations.none { it.answer }, violations.joinToString("\n"))
    }

    /** RFC 7748 §6.1, FIPS 180-4 "abc", RFC 4231 test case 1 and FIPS 197 Appendix C.1 through the decorator. */
    @Test
    fun classicalAlgorithmsAreDelegated() = runTest {
        val alice = backend.importKeyPair(
            KeyType.X25519,
            privateKey = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a".hexToBytes(),
            publicKey = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a".hexToBytes(),
        )
        val bobPublic = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f".hexToBytes()
        assertEquals(
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
            backend.keyAgreement(alice.privateKey, bobPublic).toHex(),
        )
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            backend.digest(HashAlgorithm.SHA_256, "abc".encodeToByteArray()).toHex(),
        )
        assertEquals(
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            backend.hmac(HashAlgorithm.SHA_256, ByteArray(20) { 0x0b }, "Hi There".encodeToByteArray()).toHex(),
        )
        val aes = backend.aesBlockCipher("000102030405060708090a0b0c0d0e0f".hexToBytes())
        val block = aes.encryptBlock("00112233445566778899aabbccddeeff".hexToBytes())
        assertEquals("69c4e0d86a7b0430d8cdb78070b4c55a", block.toHex())
        val ed = backend.generateKeyPair(KeyType.ED25519)
        val signature = backend.sign(SignatureAlgorithm.EDDSA, ed.privateKey, data)
        assertTrue(backend.verify(SignatureAlgorithm.EDDSA, ed.publicKey, data, signature))
    }

    /** ML-KEM and ML-DSA need nothing from the classical backend but randomness. */
    @Test
    fun aClassicalBackendWithoutPublicKeyCryptographyIsEnough() = runTest {
        val minimal = PostQuantumCryptoBackend(SymmetricOnlyBackend())
        val kem = minimal.generateKeyPair(KeyType.ML_KEM_512)
        val encapsulation = minimal.encapsulate(KemAlgorithm.ML_KEM_512, kem.publicKey)
        assertContentEquals(encapsulation.sharedSecret(), minimal.decapsulate(kem.privateKey, encapsulation.ciphertext))
        val dsa = minimal.generateKeyPair(KeyType.ML_DSA_44)
        val signature = minimal.sign(SignatureAlgorithm.ML_DSA_44, dsa.privateKey, data)
        assertTrue(minimal.verify(SignatureAlgorithm.ML_DSA_44, dsa.publicKey, data, signature))

        assertFailsWith<UnsupportedAlgorithmException> { minimal.generateKeyPair(KeyType.X25519) }
    }

    @Test
    fun operationsOfAnotherKindOfKeyAreRefused() = runTest {
        val kem = backend.generateKeyPair(KeyType.ML_KEM_512)
        val dsa = backend.generateKeyPair(KeyType.ML_DSA_44)
        val x25519 = backend.generateKeyPair(KeyType.X25519)

        assertFailsWith<UnsupportedAlgorithmException> { backend.keyAgreement(kem.privateKey, kem.publicKey) }
        assertFailsWith<UnsupportedAlgorithmException> { backend.decapsulate(x25519.privateKey, ByteArray(32)) }
        assertFailsWith<UnsupportedAlgorithmException> { backend.decapsulate(dsa.privateKey, ByteArray(768)) }
        assertFailsWith<IllegalArgumentException> { backend.sign(SignatureAlgorithm.EDDSA, dsa.privateKey, data) }
        assertFailsWith<IllegalArgumentException> { backend.sign(SignatureAlgorithm.ML_DSA_44, kem.privateKey, data) }
    }

    /** The random bytes for seeds, `m` and `rnd` are wiped once used; a key keeps its own copy of the seed. */
    @Test
    fun drawnRandomnessIsWiped() = runTest {
        val drawn = mutableListOf<ByteArray>()
        val pq = backendDrawing { size -> ByteArray(size) { 7 }.also { drawn += it } }

        val dsa = pq.generateKeyPair(KeyType.ML_DSA_44)
        pq.sign(SignatureAlgorithm.ML_DSA_44, dsa.privateKey, data)
        pq.encapsulate(KemAlgorithm.ML_KEM_512, pq.generateKeyPair(KeyType.ML_KEM_512).publicKey)

        assertEquals(listOf(32, 32, 64, 32), drawn.map { it.size })
        assertTrue(drawn.all { bytes -> bytes.all { it == 0.toByte() } })
        assertContentEquals(ByteArray(32) { 7 }, dsa.privateKey.encoded)
    }

    /** Import only checks and copies, so it draws nothing: not even for a pair-wise test, as FIPS 203 §7.1 has it. */
    @Test
    fun importDrawsNoRandomness() = runTest {
        val pq = backendDrawing { error("drew $it bytes") }
        for (type in KemAlgorithm.entries.map { it.keyType } + mlDsa.map { it.keyType }) {
            val pair = backend.generateKeyPair(type)
            pq.importKeyPair(type, pair.privateKey.encoded, pair.publicKey)
        }
    }

    /** A broken random source is caught before a key, a secret or a signature depends on it. */
    @Test
    fun aRandomSourceOfTheWrongLengthIsRefused() = runTest {
        val kem = backend.generateKeyPair(KeyType.ML_KEM_512)
        val dsa = backend.generateKeyPair(KeyType.ML_DSA_44)
        for (difference in listOf(-1, 1)) {
            val pq = backendDrawing { ByteArray(it + difference) }

            assertFailsWith<IllegalStateException> { pq.generateKeyPair(KeyType.ML_KEM_512) }
            assertFailsWith<IllegalStateException> { pq.generateKeyPair(KeyType.ML_DSA_44) }
            assertFailsWith<IllegalStateException> { pq.encapsulate(KemAlgorithm.ML_KEM_512, kem.publicKey) }
            assertFailsWith<IllegalStateException> { pq.sign(SignatureAlgorithm.ML_DSA_44, dsa.privateKey, data) }
        }
    }

    @Test
    fun aDestroyedKeyIsRefused() = runTest {
        val kem = backend.generateKeyPair(KeyType.ML_KEM_512).privateKey.also { it.destroy() }
        val dsa = backend.generateKeyPair(KeyType.ML_DSA_44).privateKey.also { it.destroy() }

        assertFailsWith<IllegalStateException> { backend.decapsulate(kem, ByteArray(768)) }
        assertFailsWith<IllegalStateException> { backend.sign(SignatureAlgorithm.ML_DSA_44, dsa, data) }
    }

    @Test
    fun keysDoNotPrintTheirMaterial() = runTest {
        val kem = backend.generateKeyPair(KeyType.ML_KEM_512)
        val encapsulation = backend.encapsulate(KemAlgorithm.ML_KEM_512, kem.publicKey)

        assertEquals("KeyPair(ML_KEM_512)", kem.toString())
        assertEquals("PrivateKey(ML_KEM_512)", kem.privateKey.toString())
        assertEquals("KemEncapsulation(768-byte ciphertext)", encapsulation.toString())
        assertEquals("PrivateKey(ML_DSA_44)", backend.generateKeyPair(KeyType.ML_DSA_44).privateKey.toString())
    }

    /** The backend has no state, and its tables are only read: operations with one key do not disturb each other. */
    @Test
    fun oneBackendServesManyCallersAtOnce() = runTest {
        val kem = backend.generateKeyPair(KeyType.ML_KEM_768)
        val dsa = backend.generateKeyPair(KeyType.ML_DSA_44)
        Stress.run(iterations = 40, parallelism = 8) {
            val encapsulation = backend.encapsulate(KemAlgorithm.ML_KEM_768, kem.publicKey)
            val secret = backend.decapsulate(kem.privateKey, encapsulation.ciphertext)
            assertContentEquals(encapsulation.sharedSecret(), secret)
            val message = byteArrayOf(iteration.toByte())
            val signature = backend.sign(SignatureAlgorithm.ML_DSA_44, dsa.privateKey, message)
            assertTrue(backend.verify(SignatureAlgorithm.ML_DSA_44, dsa.publicKey, message, signature))
        }
    }

    /** [PostQuantumCryptoBackend] as it would be if it did not answer `supports` itself. */
    private class WithoutSupportsOverrides(private val classical: CryptoBackend) :
        CryptoBackend by PostQuantumCryptoBackend(classical) {
        override suspend fun supports(type: KeyType): Boolean = classical.supports(type)
        override suspend fun supports(algorithm: SignatureAlgorithm): Boolean = classical.supports(algorithm)
        override suspend fun supports(algorithm: KemAlgorithm): Boolean = classical.supports(algorithm)
    }

    /** Only what every backend must have. */
    private class SymmetricOnlyBackend : CryptoBackend {
        private val default = DefaultCryptoBackend()

        override suspend fun randomBytes(size: Int): ByteArray = default.randomBytes(size)

        override suspend fun digest(algorithm: HashAlgorithm, data: ByteArray): ByteArray =
            default.digest(algorithm, data)

        override suspend fun hmac(algorithm: HashAlgorithm, key: ByteArray, data: ByteArray): ByteArray =
            default.hmac(algorithm, key, data)

        override suspend fun aesBlockCipher(key: ByteArray): AesBlockCipher = default.aesBlockCipher(key)
    }
}
