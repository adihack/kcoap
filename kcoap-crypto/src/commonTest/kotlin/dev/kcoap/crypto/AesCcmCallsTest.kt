package dev.kcoap.crypto

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/**
 * How often AES-CCM calls the block cipher. The JDK computes the AES key schedule for each call, and WebCrypto's are
 * asynchronous, so a call per block made a message of 1 KiB cost 130 of them.
 */
class AesCcmCallsTest {
    /** Not AES, but a cipher whose blocks depend on their input, and which counts its calls. */
    private class CountingCipher : AesBlockCipher {
        val calls = mutableListOf<String>()

        override suspend fun encryptBlock(block: ByteArray): ByteArray =
            ByteArray(16) { (block[(it + 1) % 16] * 5 + it).toByte() }.also { calls += "encryptBlock" }

        override suspend fun encryptBlocks(blocks: ByteArray): ByteArray =
            one("encryptBlocks") { super.encryptBlocks(blocks) }

        override suspend fun cbcMac(state: ByteArray, blocks: ByteArray): ByteArray =
            one("cbcMac") { super.cbcMac(state, blocks) }

        /** Counts the calls of the default implementation as the one they are on a platform. */
        private suspend fun one(name: String, call: suspend () -> ByteArray): ByteArray {
            val before = calls.toList()
            val result = call()
            calls.clear()
            calls += before + name
            return result
        }
    }

    @Test
    fun aMessageOfAnyUsualSizeTakesTwoCalls() = runTest {
        for (size in listOf(0, 1, 16, 1024, 65_535)) {
            val cipher = CountingCipher()
            val aead = AesCcm(cipher, tagLength = 8, nonceLength = 13)
            val nonce = ByteArray(13) { it.toByte() }
            val message = ByteArray(size) { (it * 7).toByte() }
            val aad = ByteArray(30) { it.toByte() }

            val sealed = aead.encrypt(nonce, message, aad)
            assertEquals(listOf("cbcMac", "encryptBlocks"), cipher.calls, "sealing $size bytes")
            cipher.calls.clear()
            assertContentEquals(message, aead.decrypt(nonce, sealed, aad))
            assertEquals(listOf("encryptBlocks", "cbcMac"), cipher.calls, "opening $size bytes")
        }
    }
}
