package dev.kcoap.crypto

import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.Stress
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Key agreement and signatures of the default backend, on every target. */
class AsymmetricTest {
    private val backend = DefaultCryptoBackend()

    @Test
    fun generatedKeysAgreeForEveryCurve() = runTest {
        for (type in listOf(KeyType.X25519, KeyType.P256, KeyType.P384)) {
            val a = backend.generateKeyPair(type)
            val b = backend.generateKeyPair(type)
            assertEquals(type.publicKeyLength, a.publicKey.size, type.name)
            assertContentEquals(
                backend.keyAgreement(a.privateKey, b.publicKey),
                backend.keyAgreement(b.privateKey, a.publicKey),
                type.name,
            )
        }
    }

    /**
     * The contract gives the backend uncompressed points, but this one also takes compressed ones, which it
     * expands with [Sec1] (the platform may not): ECDH agrees from either parity's point.
     */
    @Test
    fun p256AgreementFromCompressedPoint() = runTest {
        val a = backend.generateKeyPair(KeyType.P256)
        val b = backend.generateKeyPair(KeyType.P256)
        val bX = b.publicKey.copyOfRange(1, 33)
        for (prefix in listOf(0x02, 0x03)) {
            assertContentEquals(
                backend.keyAgreement(b.privateKey, a.publicKey),
                backend.keyAgreement(a.privateKey, byteArrayOf(prefix.toByte()) + bX),
                "prefix $prefix",
            )
        }
    }

    /**
     * Fresh keys from the platform, compressed by hand, come back unchanged from [Sec1] with either parity of
     * y: common code and every platform provider agree on the points (SEC 1 v2 §2.3.4).
     */
    @Test
    fun platformKeysRoundTripThroughSec1Compression() = runTest {
        for (type in listOf(KeyType.P256, KeyType.P384)) {
            val parities = mutableSetOf<Boolean>()
            repeat(16) {
                val point = backend.generateKeyPair(type).publicKey
                val coordinateLength = (point.size - 1) / 2
                val isOdd = point.last().toInt() and 1 == 1
                parities += isOdd
                val compressed = byteArrayOf(if (isOdd) 3 else 2) + point.copyOfRange(1, 1 + coordinateLength)
                assertEquals(point.hex(), Sec1.decompress(type, compressed).hex(), type.name)
            }
            assertEquals(setOf(true, false), parities, "$type: 16 random keys should show both parities")
        }
    }

    /**
     * Protocol code turns a backend's exceptions into protocol errors (RFC 9528 §9.8), so unusable peer
     * keys must fail with an [Exception] on every platform, also where WebCrypto rejects them with
     * something that is not one.
     */
    @Test
    fun unusablePeerKeysFailWithAnException() = runTest {
        val p256 = backend.generateKeyPair(KeyType.P256)
        val notOnTheCurve = byteArrayOf(4) + ByteArray(64) { 1 }
        assertFailsWith<Exception> { backend.keyAgreement(p256.privateKey, notOnTheCurve) }
        val xNotOnTheCurve = byteArrayOf(2) + ByteArray(31) + byteArrayOf(1)
        assertFailsWith<IllegalArgumentException> { backend.keyAgreement(p256.privateKey, xNotOnTheCurve) }
        val x25519 = backend.generateKeyPair(KeyType.X25519)
        assertFailsWith<Exception> { backend.keyAgreement(x25519.privateKey, ByteArray(31)) }

        // A malformed key is not a wrong signature, so verification does not just return false.
        for ((algorithm, key) in listOf(
            SignatureAlgorithm.ES256 to notOnTheCurve,
            SignatureAlgorithm.ES256 to xNotOnTheCurve,
            SignatureAlgorithm.ES384 to byteArrayOf(4) + ByteArray(96) { 1 },
            SignatureAlgorithm.ES384 to ByteArray(97),
            SignatureAlgorithm.EDDSA to ByteArray(31),
        )) {
            assertFailsWith<IllegalArgumentException>("$algorithm, ${key.size} bytes") {
                backend.verify(algorithm, key, ByteArray(1), ByteArray(algorithm.signatureLength))
            }
        }
    }

    /**
     * RFC 7748 §6.1: a peer key of low order gives the all-zero secret under every private key, so an attacker knows
     * it. Some platforms refuse such a key and others return the zeros; this backend always refuses.
     */
    @Test
    fun rfc7748Section6_1AKeyOfLowOrderIsRefused() = runTest {
        val own = backend.generateKeyPair(KeyType.X25519)
        val one = ByteArray(32).also { it[0] = 1 }
        for (lowOrder in listOf(ByteArray(32), one)) {
            val refused = assertFailsWith<Exception> { backend.keyAgreement(own.privateKey, lowOrder) }
            assertFalse(refused is UnsupportedAlgorithmException, "$refused")
        }
        assertTrue(backend.supports(KeyType.X25519), "the algorithm is there")
    }

    @Test
    fun signaturesRoundTripAndRejectTampering() = runTest {
        for (algorithm in listOf(SignatureAlgorithm.EDDSA, SignatureAlgorithm.ES256, SignatureAlgorithm.ES384)) {
            val key = backend.generateKeyPair(algorithm.keyType)
            val data = "signed by ${algorithm.name}".encodeToByteArray()
            val signature = backend.sign(algorithm, key.privateKey, data)
            assertEquals(algorithm.signatureLength, signature.size, algorithm.name)
            assertTrue(backend.verify(algorithm, key.publicKey, data, signature), algorithm.name)
            signature[3] = (signature[3].toInt() xor 1).toByte()
            assertFalse(backend.verify(algorithm, key.publicKey, data, signature), algorithm.name)
            assertFalse(backend.verify(algorithm, key.publicKey, data, signature.copyOf(10)), algorithm.name)
        }
    }

    @Test
    fun rejectsMismatchedOrForeignKeys() = runTest {
        val ed = backend.generateKeyPair(KeyType.ED25519)
        assertFailsWith<IllegalArgumentException> { backend.sign(SignatureAlgorithm.ES256, ed.privateKey, ByteArray(1)) }
        val foreign = object : PrivateKey(KeyType.X25519) {}
        assertFailsWith<IllegalArgumentException> { backend.keyAgreement(foreign, ByteArray(32)) }
        assertFailsWith<IllegalArgumentException> { backend.importKeyPair(KeyType.X25519, ByteArray(32), ByteArray(31)) }
    }

    @Test
    fun postQuantumIsNotInTheDefaultBackend() = runTest {
        assertFailsWith<UnsupportedAlgorithmException> { backend.generateKeyPair(KeyType.ML_KEM_512) }
        assertFailsWith<UnsupportedAlgorithmException> { backend.encapsulate(KemAlgorithm.ML_KEM_512, ByteArray(800)) }
        val kemKey = SoftwarePrivateKey(KeyType.ML_KEM_512, ByteArray(1632))
        assertFailsWith<UnsupportedAlgorithmException> { backend.decapsulate(kemKey, ByteArray(768)) }
        assertFailsWith<UnsupportedAlgorithmException> { backend.keyAgreement(kemKey, ByteArray(800)) }
        val dsaKey = SoftwarePrivateKey(KeyType.ML_DSA_44, ByteArray(32))
        assertFailsWith<UnsupportedAlgorithmException> { backend.sign(SignatureAlgorithm.ML_DSA_44, dsaKey, ByteArray(1)) }
        assertFailsWith<UnsupportedAlgorithmException> {
            backend.verify(SignatureAlgorithm.ML_DSA_44, ByteArray(1312), ByteArray(1), ByteArray(2420))
        }
    }

    @Test
    fun keysNeverPrintMaterial() = runTest {
        val pair = backend.generateKeyPair(KeyType.X25519)
        assertEquals("KeyPair(X25519)", pair.toString())
        assertEquals("PrivateKey(X25519)", pair.privateKey.toString())
    }

    /** A destroyed key fails closed: its zeroed bytes would be a valid, publicly known key. */
    @Test
    fun destroyedKeysCannotBeUsed() = runTest {
        val pair = backend.generateKeyPair(KeyType.X25519)
        val peer = backend.generateKeyPair(KeyType.X25519)
        val software = pair.privateKey as SoftwarePrivateKey
        software.destroy()
        software.destroy()
        assertFailsWith<IllegalStateException> { software.encoded() }
        assertFailsWith<IllegalStateException> { backend.keyAgreement(software, peer.publicKey) }
    }

    /**
     * A shutdown racing a handshake: a destroy() on another thread while encoded() copies the key never hands out the
     * zeroed bytes. Either the whole key comes back, or the call throws. An ML-KEM key takes longer to copy and wipe.
     */
    @Test
    fun aKeyDestroyedWhileItIsReadIsNeverReadAsZeros() = runTest {
        for ((type, length) in listOf(KeyType.X25519 to 32, KeyType.ML_KEM_768 to 2400)) {
            val material = ByteArray(length) { (it % 127 + 1).toByte() }
            Stress.run(iterations = 200) {
                val key = SoftwarePrivateKey(type, material)
                // Each reader reads until the key is destroyed and returns what it read before.
                val reader = suspend {
                    val reads = mutableListOf<ByteArray>()
                    try {
                        repeat(50) { reads += key.encoded() }
                    } catch (_: IllegalStateException) {
                    }
                    reads
                }
                val end = suspend { emptyList<ByteArray>().also { key.destroy() } }
                val results = Stress.race(reader, reader, reader, end)
                for (read in results.flatMap { it.getOrThrow() }) assertContentEquals(material, read)
                assertFailsWith<IllegalStateException> { key.encoded() }
            }
        }
    }

    @Test
    fun shake256DigestAndHmacRestrictions() = runTest {
        assertEquals(64, backend.digest(HashAlgorithm.SHAKE256, ByteArray(0)).size)
        assertEquals(32, backend.digest(HashAlgorithm.SHA_256, ByteArray(0)).size)
        assertFailsWith<UnsupportedAlgorithmException> { backend.hmac(HashAlgorithm.SHAKE256, ByteArray(16), ByteArray(0)) }
        assertFailsWith<IllegalArgumentException> { backend.aesBlockCipher(ByteArray(15)) }
    }
}
