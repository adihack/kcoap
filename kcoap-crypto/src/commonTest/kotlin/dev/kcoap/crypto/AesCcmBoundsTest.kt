package dev.kcoap.crypto

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFailsWith

/**
 * The lengths AES-CCM takes, over a block cipher that answers everything with zeros. Then every message is its own
 * ciphertext and every tag is zero, so nothing but the length is left to refuse a message for: with a real cipher, the
 * wrong tag would hide a missing check. RFC 3610's vectors run on real backends, in kcoap-crypto-default.
 */
class AesCcmBoundsTest {
    private val nonce = ByteArray(13)
    private val none = ByteArray(0)
    private val aead = AesCcm(AesBlockCipher { ByteArray(16) }, tagLength = 8, nonceLength = 13)

    /** RFC 3610 §2: with a 13-byte nonce the length field has two bytes, and 65536 would be written as 0. */
    @Test
    fun rfc3610Section2NoMessageIsLongerThanItsLengthFieldCanSay() = runTest {
        val longest = ByteArray(65_535)
        assertContentEquals(longest, aead.decrypt(nonce, longest + ByteArray(8), none))
        assertContentEquals(longest + ByteArray(8), aead.encrypt(nonce, longest, none))

        assertFailsWith<AeadAuthenticationException> { aead.decrypt(nonce, ByteArray(65_536 + 8), none) }
        assertFailsWith<IllegalArgumentException> { aead.encrypt(nonce, ByteArray(65_536), none) }
    }

    /** An empty message is a tag and nothing else; what is shorter than a tag is no message. */
    @Test
    fun aMessageHasAWholeTag() = runTest {
        assertContentEquals(none, aead.decrypt(nonce, ByteArray(8), none))
        for (size in 0..7) {
            assertFailsWith<AeadAuthenticationException>("$size") { aead.decrypt(nonce, ByteArray(size), none) }
        }
        for (changed in 0..7) {
            val tag = ByteArray(8).also { it[changed] = 1 }
            assertFailsWith<AeadAuthenticationException>("byte $changed of the tag") { aead.decrypt(nonce, tag, none) }
        }
    }
}
