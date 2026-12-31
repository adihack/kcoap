package dev.kcoap.crypto.pq

import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.SoftwarePrivateKey
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.pq.vectors.ML_DSA_KEYS_OUT_OF_RANGE
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Round trips and input checks of ML-DSA (FIPS 204), for every parameter set. */
class MlDsaTest {
    private val backend = PostQuantumCryptoBackend(DefaultCryptoBackend())
    private val algorithms = MlDsa.entries.map { it.algorithm }
    private val message = "EDHOC message_3".encodeToByteArray()

    @Test
    fun aSignatureVerifiesForItsMessageAndKeyOnly() = runTest {
        for (algorithm in algorithms) {
            val type = algorithm.keyType
            val pair = backend.generateKeyPair(type)
            val other = backend.generateKeyPair(type)

            // Nothing, less than a block of SHAKE256, and more than two.
            for (data in listOf(ByteArray(0), message, ByteArray(300) { it.toByte() })) {
                val signature = backend.sign(algorithm, pair.privateKey, data)

                assertEquals(algorithm.signatureLength, signature.size, algorithm.name)
                assertTrue(backend.verify(algorithm, pair.publicKey, data, signature), algorithm.name)
                assertFalse(backend.verify(algorithm, pair.publicKey, data + byteArrayOf(0), signature), algorithm.name)
                assertFalse(backend.verify(algorithm, other.publicKey, data, signature), algorithm.name)
            }
            assertEquals(type.publicKeyLength, pair.publicKey.size, algorithm.name)
            assertEquals(type.seedLength, pair.privateKey.encoded.size, algorithm.name)
        }
    }

    /** One bit in every 37th byte of the signature, and in every byte of its hint. */
    @Test
    fun aChangedSignatureDoesNotVerify() = runTest {
        for (algorithm in algorithms) {
            val pair = backend.generateKeyPair(algorithm.keyType)
            val signature = backend.sign(algorithm, pair.privateKey, message)
            for (index in signature.indices step 37) {
                val changed = signature.flipped(index, index % 8)
                assertFalse(backend.verify(algorithm, pair.publicKey, message, changed), "$algorithm, byte $index")
            }
            for (index in signature.size - 80 until signature.size) {
                val changed = signature.flipped(index)
                assertFalse(backend.verify(algorithm, pair.publicKey, message, changed), "$algorithm, byte $index")
            }
        }
    }

    /** FIPS 204 §3.4: every signature is made with fresh randomness. */
    @Test
    fun signaturesOfOneMessageDiffer() = runTest {
        val key = backend.generateKeyPair(KeyType.ML_DSA_44).privateKey
        val a = backend.sign(SignatureAlgorithm.ML_DSA_44, key, message)
        val b = backend.sign(SignatureAlgorithm.ML_DSA_44, key, message)
        assertFalse(a.contentEquals(b))
    }

    /**
     * ExpandMask (FIPS 204 Algorithm 34) counts the polynomials of y with two bytes. ML-DSA-87 needs the second from its
     * 37th round on, which one of some 50,000 signatures gets to, and this is one.
     */
    @Test
    fun aSignatureOfManyRoundsIsRight() = runTest {
        val vector = SignatureOfManyRounds
        val key = SoftwarePrivateKey(vector.algorithm.keyType, vector.seed)
        val signature = scriptedBackend(ByteArray(32)).sign(vector.algorithm, key, vector.message)
        assertEquals(vector.SIGNATURE_SHA256, backend.digest(HashAlgorithm.SHA_256, signature).toHex())
    }

    /** FIPS 204 §3.6.2: a signature of another length is wrong, and a key of another length an error of the caller. */
    @Test
    fun wrongLengthsAreRefused() = runTest {
        for (algorithm in algorithms) {
            val type = algorithm.keyType
            val pair = backend.generateKeyPair(type)
            val seed = pair.privateKey.encoded
            val signature = backend.sign(algorithm, pair.privateKey, message)

            for (wrong in listOf(ByteArray(0), signature.copyOf(signature.size - 1), signature + byteArrayOf(0))) {
                assertFalse(backend.verify(algorithm, pair.publicKey, message, wrong), algorithm.name)
            }
            for (wrong in listOf(ByteArray(0), pair.publicKey.copyOf(32), pair.publicKey + byteArrayOf(0))) {
                assertFailsWith<IllegalArgumentException> { backend.verify(algorithm, wrong, message, signature) }
                assertFailsWith<IllegalArgumentException> { backend.importKeyPair(type, seed, wrong) }
            }
            val expandedLength = checkNotNull(type.expandedPrivateKeyLength)
            for (size in listOf(0, 31, 33, expandedLength - 1, expandedLength, expandedLength + 1)) {
                val wrong = seed.copyOf(size)
                assertFailsWith<IllegalArgumentException> { backend.importKeyPair(type, wrong, pair.publicKey) }
                val stored = SoftwarePrivateKey(type, wrong)
                assertFailsWith<IllegalArgumentException> { backend.sign(algorithm, stored, message) }
            }
        }
    }

    @Test
    fun keysThatDoNotBelongTogetherAreRefused() = runTest {
        for (type in algorithms.map { it.keyType }) {
            val pair = backend.generateKeyPair(type)
            val seed = pair.privateKey.encoded
            val otherKey = backend.generateKeyPair(type).publicKey

            backend.importKeyPair(type, seed, pair.publicKey)
            assertFailsWith<IllegalArgumentException> { backend.importKeyPair(type, seed, otherKey) }
            assertFailsWith<IllegalArgumentException> { backend.importKeyPair(type, seed.flipped(31), pair.publicKey) }
        }
    }

    /** skDecode (FIPS 204 Algorithm 25) leaves open what to do with these: their s1 or s2 is too large for its bounds. */
    @Test
    fun aKeyWithASecretOutOfRangeIsRefused() = runTest {
        for (key in ML_DSA_KEYS_OUT_OF_RANGE) {
            val stored = SoftwarePrivateKey(key.type, key.privateKey.hexToBytes())
            assertFailsWith<IllegalArgumentException>(key.name) {
                backend.sign(SignatureAlgorithm.ML_DSA_44, stored, message)
            }
        }
    }

    @Test
    fun aKeyOfAnotherTypeOrBackendIsRefused() = runTest {
        val key65 = backend.generateKeyPair(KeyType.ML_DSA_65)
        val foreign = object : PrivateKey(KeyType.ML_DSA_44) {}
        for (key in listOf(key65.privateKey, foreign)) {
            assertFailsWith<IllegalArgumentException> { backend.sign(SignatureAlgorithm.ML_DSA_44, key, message) }
        }
    }

    @Test
    fun argumentsAreLeftAlone() = runTest {
        val algorithm = SignatureAlgorithm.ML_DSA_65
        val seed = ByteArray(32) { it.toByte() }
        val publicKey = scriptedBackend(seed).generateKeyPair(algorithm.keyType).publicKey
        val pair = backend.importKeyPair(algorithm.keyType, seed, publicKey)
        val data = message.copyOf()
        val signature = backend.sign(algorithm, pair.privateKey, data)
        val before = signature.copyOf()
        assertTrue(backend.verify(algorithm, publicKey, data, signature))

        assertContentEquals(ByteArray(32) { it.toByte() }, seed)
        assertContentEquals(seed, pair.privateKey.encoded)
        assertContentEquals(pair.publicKey, publicKey)
        assertContentEquals(message, data)
        assertContentEquals(before, signature)
    }
}
