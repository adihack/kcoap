package dev.kcoap.crypto

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * What HKDF leaves in memory: nothing but the key it returns. RFC 5869's own test vectors run on real backends, in
 * kcoap-crypto-default's HkdfTest.
 */
class HkdfWipingTest {
    private val prk = ByteArray(32) { 7 }
    private val info = byteArrayOf(1, 2, 3)

    /** RFC 5869 §2.3: T(1) is the first 32 bytes of the output, so every copy of a T(n) is a copy of the key. */
    @Test
    fun rfc5869Section2_3ExpandWipesItsBlocksAndTheirCopies() = runTest {
        val backend = RecordingBackend()
        val okm = Hkdf(backend, HashAlgorithm.SHA_256).expand(prk, info, 70)

        assertContentEquals(ByteArray(32) { 1 } + ByteArray(32) { 2 } + ByteArray(6) { 3 }, okm)
        assertEquals(
            listOf(info + 1, ByteArray(32) { 1 } + info + 2, ByteArray(32) { 2 } + info + 3).map { it.toList() },
            backend.seen,
            "T(n) = HMAC(PRK, T(n-1) | info | n)",
        )
        backend.assertAllWiped()
        assertContentEquals(ByteArray(32) { 7 }, prk, "the caller's PRK stays")
        assertContentEquals(byteArrayOf(1, 2, 3), info)
    }

    @Test
    fun rfc5869Section2_2DeriveWipesThePrkInBetween() = runTest {
        val backend = RecordingBackend()
        Hkdf(backend, HashAlgorithm.SHA_256).derive(salt = ByteArray(0), ikm = byteArrayOf(9), info = info, length = 16)
        assertEquals(2, backend.results.size)
        // The IKM is the caller's.
        assertContentEquals(byteArrayOf(9), backend.inputs.removeAt(0))
        backend.assertAllWiped()
    }

    /** RFC 5869 §2.3: the counter is one byte, so block 256 would repeat the input of an earlier one. */
    @Test
    fun rfc5869Section2_3TheOutputHasAtMost255Blocks() = runTest {
        val hkdf = Hkdf(RecordingBackend(), HashAlgorithm.SHA_256)
        assertEquals(255 * 32, hkdf.expand(prk, info, 255 * 32).size)
        assertEquals(0, hkdf.expand(prk, info, 0).size)
        for (length in listOf(255 * 32 + 1, 256 * 32, Int.MAX_VALUE, -1)) {
            assertFailsWith<IllegalArgumentException>("$length") { hkdf.expand(prk, info, length) }
        }
    }

    @Test
    fun aFailureLeavesNothingBehindEither() = runTest {
        val backend = RecordingBackend(failingCall = 3)
        val hkdf = Hkdf(backend, HashAlgorithm.SHA_256)
        assertFailsWith<IllegalStateException> { hkdf.expand(prk, info, 70) }
        assertEquals(2, backend.results.size)
        backend.assertAllWiped()

        val second = RecordingBackend(failingCall = 2)
        assertFailsWith<IllegalStateException> { Hkdf(second, HashAlgorithm.SHA_256).derive(info, info.copyOf(), info, 16) }
        assertTrue(second.results.single().all { it == 0.toByte() }, "the PRK")
    }

    /** Answers the n-th HMAC with 32 bytes of n, and keeps every array it took as data or handed out. */
    private class RecordingBackend(private val failingCall: Int = Int.MAX_VALUE) : CryptoBackend {
        val seen = mutableListOf<List<Byte>>()
        val inputs = mutableListOf<ByteArray>()
        val results = mutableListOf<ByteArray>()

        override suspend fun hmac(algorithm: HashAlgorithm, key: ByteArray, data: ByteArray): ByteArray {
            seen += data.toList()
            inputs += data
            check(seen.size < failingCall) { "the platform failed" }
            return ByteArray(algorithm.outputLength) { seen.size.toByte() }.also { results += it }
        }

        fun assertAllWiped() {
            for ((kind, arrays) in listOf("input" to inputs, "result" to results)) {
                arrays.forEachIndexed { i, array -> assertTrue(array.all { it == 0.toByte() }, "$kind ${i + 1}: ${array.toList()}") }
            }
        }

        override suspend fun randomBytes(size: Int) = throw UnsupportedAlgorithmException("randomBytes")
        override suspend fun digest(algorithm: HashAlgorithm, data: ByteArray) = throw UnsupportedAlgorithmException("digest")
        override suspend fun aesBlockCipher(key: ByteArray) = throw UnsupportedAlgorithmException("aesBlockCipher")
    }
}
