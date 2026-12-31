package dev.kcoap.oscore.fuzz

import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.AesBlockCipher
import dev.kcoap.crypto.AesCcm
import dev.kcoap.crypto.CryptoBackend
import kotlin.random.Random

/**
 * [delegate] with AES-CCM over [MixingCipher] in place of AES. A fuzz round protects hundreds of messages, and where
 * AES comes from WebCrypto each block of 16 bytes is a promise of its own: a round would take seconds. What the rounds
 * are after is the state behind the cipher; `OscoreFuzzTest` has the cipher itself. Random bytes come from [random],
 * the seed's, so a round does the same again; only the keys EDHOC generates are other ones each time.
 */
internal class FuzzCrypto(private val delegate: CryptoBackend, private val random: Random) : CryptoBackend by delegate {
    override suspend fun randomBytes(size: Int): ByteArray = random.nextBytes(size)

    override suspend fun aesBlockCipher(key: ByteArray): AesBlockCipher = MixingCipher(key)

    /** Overridden as well: the delegate's own would go on using the delegate's cipher. */
    override suspend fun aead(algorithm: AeadAlgorithm, key: ByteArray): Aead =
        AesCcm(aesBlockCipher(key), tagLength = algorithm.tagLength, nonceLength = algorithm.nonceLength)
}

/**
 * Not a secure cipher, but one in which every bit of the key and the block changes about half of the output, so that no
 * changed message verifies: ChaCha's quarter round (RFC 8439 §2.1), the key added before each. CCM never decrypts a
 * block.
 */
private class MixingCipher(private val key: ByteArray) : AesBlockCipher {
    override suspend fun encryptBlock(block: ByteArray): ByteArray {
        val words = IntArray(4) { word(block, it) }
        repeat(ROUNDS) { round ->
            for (i in words.indices) words[i] += word(key, (i + round) % (key.size / 4)) + round
            var (a, b, c, d) = words
            a += b; d = (d xor a).rotateLeft(16)
            c += d; b = (b xor c).rotateLeft(12)
            a += b; d = (d xor a).rotateLeft(8)
            c += d; b = (b xor c).rotateLeft(7)
            words[0] = a; words[1] = b; words[2] = c; words[3] = d
        }
        return ByteArray(block.size) { (words[it / 4] shr (it % 4 * 8)).toByte() }
    }

    private fun word(bytes: ByteArray, index: Int): Int =
        (0..3).fold(0) { word, i -> word or ((bytes[index * 4 + i].toInt() and 0xFF) shl (i * 8)) }

    private companion object {
        const val ROUNDS = 8
    }
}
