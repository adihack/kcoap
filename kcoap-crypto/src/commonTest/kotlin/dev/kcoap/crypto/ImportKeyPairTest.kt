package dev.kcoap.crypto

import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

/** What the default `importKeyPair` checks for every backend: lengths, ranges and points, without cryptography. */
class ImportKeyPairTest {
    private val backend = object : CryptoBackend {
        override suspend fun randomBytes(size: Int): ByteArray = ByteArray(size)
        override suspend fun digest(algorithm: HashAlgorithm, data: ByteArray): ByteArray = ByteArray(algorithm.outputLength)
        override suspend fun hmac(algorithm: HashAlgorithm, key: ByteArray, data: ByteArray): ByteArray = ByteArray(algorithm.outputLength)
        override suspend fun aesBlockCipher(key: ByteArray): AesBlockCipher = AesBlockCipher { it.copyOf() }
    }

    private val p256G = EcPoints.P256_G_UNCOMPRESSED.hexToBytes()
    private val p384G = EcPoints.P384_G_UNCOMPRESSED.hexToBytes()

    private suspend fun imported(type: KeyType, privateKey: ByteArray, publicKey: ByteArray): ByteArray =
        (backend.importKeyPair(type, privateKey, publicKey).privateKey as SoftwarePrivateKey).encoded()

    private suspend fun assertRefused(type: KeyType, privateKey: ByteArray, publicKey: ByteArray, why: String) {
        val e = assertFailsWith<IllegalArgumentException>("$type: $why") { backend.importKeyPair(type, privateKey, publicKey) }
        if (privateKey.size > 3) assertFalse(privateKey.toHex() in e.message.orEmpty(), "the message shows no key")
    }

    @Test
    fun aPrivateKeyHasTheLengthOfItsType() = runTest {
        val lengths = mapOf(KeyType.X25519 to 32, KeyType.X448 to 56, KeyType.ED25519 to 32)
        for ((type, length) in lengths) {
            val publicKey = ByteArray(type.publicKeyLength) { 9 }
            assertContentEquals(ByteArray(length) { 1 }, imported(type, ByteArray(length) { 1 }, publicKey))
            for (wrong in listOf(0, 5, length - 1, length + 1, 2 * length)) {
                assertRefused(type, ByteArray(wrong) { 1 }, publicKey, "$wrong bytes")
            }
        }
        for (type in listOf(KeyType.ML_KEM_512, KeyType.ML_DSA_44)) {
            val publicKey = ByteArray(type.publicKeyLength)
            val seed = type.seedLength!!
            val expanded = type.expandedPrivateKeyLength!!
            for (length in listOf(seed, expanded)) assertEquals(length, imported(type, ByteArray(length), publicKey).size)
            for (wrong in listOf(0, seed - 1, seed + 1, expanded - 1)) assertRefused(type, ByteArray(wrong), publicKey, "$wrong bytes")
        }
    }

    /** SEC 1 v2 §3.2.1: a private key is a number from 1 to n - 1. */
    @Test
    fun sec1Section3_2_1AnEcPrivateKeyIsBelowTheOrderAndNotZero() = runTest {
        val p256Order = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
        val p384Order = "ffffffffffffffffffffffffffffffffffffffffffffffff" + "c7634d81f4372ddf581a0db248b0a77aecec196accc52973"
        for ((type, order, point) in listOf(Triple(KeyType.P256, p256Order, p256G), Triple(KeyType.P384, p384Order, p384G))) {
            val length = order.length / 2
            val one = ByteArray(length).also { it[length - 1] = 1 }
            val largest = (order.dropLast(1) + (order.last().digitToInt() - 1)).hexToBytes()
            assertContentEquals(one, imported(type, one, point))
            assertContentEquals(largest, imported(type, largest, point))

            assertRefused(type, ByteArray(length), point, "zero")
            assertRefused(type, order.hexToBytes(), point, "n")
            assertRefused(type, (order.dropLast(1) + (order.last().digitToInt() + 1)).hexToBytes(), point, "n + 1")
            assertRefused(type, ByteArray(length) { -1 }, point, "all ones")
            assertRefused(type, ByteArray(0), point, "empty")
            assertRefused(type, ByteArray(40) { -1 }.copyOf(length + 1), point, "too long")
        }
    }

    /** kcoap 0.1.0 took scalars whose leading zeros were stripped, as some key tools write them. */
    @Test
    fun anEcPrivateKeyWithoutItsLeadingZerosIsPadded() = runTest {
        assertEquals("00".repeat(29) + "010203", imported(KeyType.P256, byteArrayOf(1, 2, 3), p256G).toHex())
        assertEquals("00".repeat(47) + "07", imported(KeyType.P384, byteArrayOf(7), p384G).toHex())
        assertRefused(KeyType.P256, ByteArray(3), p256G, "a short zero")
    }

    @Test
    fun anEcPublicKeyIsAnUncompressedPointOnTheCurve() = runTest {
        val scalar = ByteArray(32) { 1 }
        assertRefused(KeyType.P256, scalar, ByteArray(65), "zeros")
        assertRefused(KeyType.P256, scalar, p256G.copyOf().also { it[64] = (it[64] + 1).toByte() }, "off the curve")
        assertRefused(KeyType.P256, scalar, EcPoints.P256_G_COMPRESSED.hexToBytes(), "compressed")
        assertRefused(KeyType.P384, ByteArray(48) { 1 }, p256G, "a point of P-256")
    }
}
