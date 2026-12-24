package dev.kcoap.crypto

import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.vectors.CcmVector
import dev.kcoap.crypto.vectors.RFC3610_VECTORS
import dev.kcoap.crypto.vectors.RFC8613_AEAD_VECTORS
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class AesCcmTest {
    private val backend = DefaultCryptoBackend()

    private suspend fun ccm(v: CcmVector) =
        AesCcm(backend.aesBlockCipher(v.key.hex()), tagLength = v.tagLength, nonceLength = v.nonce.length / 2)

    @Test
    fun rfc3610PacketVectors() = runTest {
        assertEquals(24, RFC3610_VECTORS.size)
        RFC3610_VECTORS.forEach { v -> checkVector(v, ccm(v)) }
    }

    @Test
    fun rfc8613OscoreVectorsThroughBackendAead() = runTest {
        RFC8613_AEAD_VECTORS.forEach { v ->
            checkVector(v, backend.aead(AeadAlgorithm.AES_CCM_16_64_128, v.key.hex()))
        }
    }

    @Test
    fun rejectsTamperedTagCiphertextAndAad() = runTest {
        val v = RFC8613_AEAD_VECTORS.first()
        val aead = ccm(v)
        val ct = v.ciphertext.hex()
        for (index in ct.indices) {
            val tampered = ct.copyOf().also { it[index] = (it[index].toInt() xor 0x01).toByte() }
            assertFailsWith<AeadAuthenticationException>("byte $index") {
                aead.decrypt(v.nonce.hex(), tampered, v.aad.hex())
            }
        }
        assertFailsWith<AeadAuthenticationException> {
            aead.decrypt(v.nonce.hex(), ct, v.aad.hex() + byteArrayOf(0))
        }
        assertFailsWith<AeadAuthenticationException> {
            aead.decrypt(v.nonce.hex(), ct.copyOf(v.tagLength - 1), v.aad.hex())
        }
    }

    @Test
    fun emptyPlaintextAndEmptyAad() = runTest {
        val aead = backend.aead(AeadAlgorithm.AES_CCM_16_128_128, ByteArray(16) { it.toByte() })
        val nonce = ByteArray(13) { (0xA0 + it).toByte() }
        val ct = aead.encrypt(nonce, ByteArray(0), ByteArray(0))
        assertEquals(16, ct.size)
        assertEquals(0, aead.decrypt(nonce, ct, ByteArray(0)).size)
    }

    /**
     * RFC 3610 §2: with L = 2 a message has fewer than 2^16 bytes, so a longer ciphertext cannot be one that was
     * sealed. That is a forgery like any other and not a mistake of the caller, who got it from a peer.
     */
    @Test
    fun rfc3610Section2TheLengthFieldLimitsAMessageTo65535Bytes() = runTest {
        val aead = backend.aead(AeadAlgorithm.AES_CCM_16_64_128, ByteArray(16) { it.toByte() })
        val nonce = ByteArray(13) { it.toByte() }
        val longest = ByteArray(65_535) { (it * 31).toByte() }

        val sealed = aead.encrypt(nonce, longest, ByteArray(0))
        assertEquals(65_535 + 8, sealed.size)
        assertContentEquals(longest, aead.decrypt(nonce, sealed, ByteArray(0)))

        val refused = assertFailsWith<IllegalArgumentException> { aead.encrypt(nonce, ByteArray(65_536), ByteArray(0)) }
        assertTrue("65536" in refused.message.orEmpty() && "65535" in refused.message.orEmpty(), "says both: ${refused.message}")
        assertFailsWith<AeadAuthenticationException> { aead.decrypt(nonce, ByteArray(65_536 + 8), ByteArray(0)) }
    }

    /** With L = 8 the same message is no problem, and the tag still decides. */
    @Test
    fun aSevenByteNonceLeavesRoomForLongerMessages() = runTest {
        val aead = backend.aead(AeadAlgorithm.AES_CCM_64_64_128, ByteArray(16) { it.toByte() })
        val nonce = ByteArray(7) { it.toByte() }
        val plaintext = ByteArray(65_536) { (it * 31).toByte() }

        val sealed = aead.encrypt(nonce, plaintext, ByteArray(0))
        assertContentEquals(plaintext, aead.decrypt(nonce, sealed, ByteArray(0)))
        sealed[65_535] = (sealed[65_535].toInt() xor 1).toByte()
        assertFailsWith<AeadAuthenticationException> { aead.decrypt(nonce, sealed, ByteArray(0)) }
    }

    private suspend fun checkVector(v: CcmVector, aead: Aead) {
        assertEquals(v.ciphertext, aead.encrypt(v.nonce.hex(), v.plaintext.hex(), v.aad.hex()).hex(), v.name)
        assertEquals(v.plaintext, aead.decrypt(v.nonce.hex(), v.ciphertext.hex(), v.aad.hex()).hex(), v.name)
    }
}
