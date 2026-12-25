package dev.kcoap.crypto

import dev.kcoap.common.constantTimeEquals

/**
 * AES-CCM (RFC 3610 / NIST SP 800-38C) on top of a raw AES block cipher.
 *
 * Written in common code because no Apple framework and neither the stock JDK nor Android providers
 * offer CCM, yet it is the default AEAD of OSCORE and of EDHOC cipher suites 0-3.
 *
 * The message length is written into L bytes (RFC 3610 §2), so a long nonce makes for short messages: with the
 * 13-byte nonce of AES-CCM-16-*, L is 2 and a message has at most 65535 bytes
 * ([AeadAlgorithm.maxPlaintextLength]). [encrypt] refuses a longer plaintext with an [IllegalArgumentException];
 * for [decrypt] a longer ciphertext is a forgery, since nobody can have sealed it.
 *
 * @param tagLength M in RFC 3610: 4, 6, 8, 10, 12, 14 or 16 bytes.
 * @param nonceLength 15 - L: 7..13 bytes (13 for AES-CCM-16-*, 7 for AES-CCM-64-*).
 */
public class AesCcm(
    private val block: AesBlockCipher,
    override val tagLength: Int,
    override val nonceLength: Int,
) : Aead {
    init {
        require(tagLength in 4..16 && tagLength % 2 == 0) { "Invalid CCM tag length: $tagLength" }
        require(nonceLength in 7..13) { "Invalid CCM nonce length: $nonceLength" }
    }

    /** Size of the length field L, in bytes. */
    private val lengthFieldSize = 15 - nonceLength

    private val maxMessageLength = ccmMaxMessageLength(nonceLength)

    override suspend fun encrypt(nonce: ByteArray, plaintext: ByteArray, associatedData: ByteArray): ByteArray {
        checkNonce(nonce)
        require(plaintext.size <= maxMessageLength) {
            "A message of ${plaintext.size} bytes is too long for AES-CCM with a $nonceLength-byte nonce, " +
                "which takes at most $maxMessageLength"
        }
        val tag = cbcMac(nonce, associatedData, plaintext)
        val output = ByteArray(plaintext.size + tagLength)
        val s0 = ctrXor(nonce, plaintext, plaintext.size, output)
        for (i in 0 until tagLength) {
            output[plaintext.size + i] = (tag[i].toInt() xor s0[i].toInt()).toByte()
        }
        return output
    }

    override suspend fun decrypt(nonce: ByteArray, ciphertext: ByteArray, associatedData: ByteArray): ByteArray {
        checkNonce(nonce)
        if (ciphertext.size < tagLength) throw AeadAuthenticationException()
        val messageLength = ciphertext.size - tagLength
        if (messageLength > maxMessageLength) throw AeadAuthenticationException()

        val plaintext = ByteArray(messageLength)
        val s0 = ctrXor(nonce, ciphertext, messageLength, plaintext)
        val tag = cbcMac(nonce, associatedData, plaintext)

        val expectedTag = ByteArray(tagLength) { i -> (tag[i].toInt() xor s0[i].toInt()).toByte() }
        val receivedTag = ciphertext.copyOfRange(messageLength, ciphertext.size)
        if (!constantTimeEquals(expectedTag, receivedTag)) {
            plaintext.fill(0)
            throw AeadAuthenticationException()
        }
        return plaintext
    }

    private fun checkNonce(nonce: ByteArray) {
        require(nonce.size == nonceLength) { "CCM nonce must be $nonceLength bytes, got ${nonce.size}" }
    }

    /**
     * CBC-MAC over B0 || encoded AAD || message (RFC 3610 §2.2), the last two padded with zeros to whole blocks. Returns
     * the full 16-byte MAC state. One call of the cipher for messages up to [SEGMENT], and one more for each further
     * segment, so that a long message is not copied as a whole.
     */
    private suspend fun cbcMac(nonce: ByteArray, aad: ByteArray, message: ByteArray): ByteArray {
        val aadLength = if (aad.isEmpty()) ByteArray(0) else encodeAadLength(aad.size)
        val head = BLOCK + BLOCK * blocksIn(aadLength.size + aad.size)
        var end = minOf(message.size, SEGMENT)
        val first = ByteArray(head + BLOCK * blocksIn(end))
        val adataFlag = if (aad.isNotEmpty()) 0x40 else 0
        first[0] = (adataFlag or (((tagLength - 2) / 2) shl 3) or (lengthFieldSize - 1)).toByte()
        nonce.copyInto(first, destinationOffset = 1)
        writeBigEndian(message.size.toLong(), first, offset = 1 + nonceLength, size = lengthFieldSize)
        aadLength.copyInto(first, BLOCK)
        aad.copyInto(first, BLOCK + aadLength.size)
        message.copyInto(first, head, 0, end)

        var mac = block.cbcMac(ByteArray(BLOCK), first)
        while (end < message.size) {
            val start = end
            end = start + minOf(message.size - start, SEGMENT)
            val blocks = ByteArray(BLOCK * blocksIn(end - start))
            message.copyInto(blocks, 0, start, end)
            mac = block.cbcMac(mac, blocks)
        }
        return mac
    }

    /**
     * CTR mode (RFC 3610 §2.3): XORs the first [size] bytes of [input] with the key stream from counter 1 on, into
     * [output]. Returns S_0, the block of counter 0, which hides the tag. As few calls of the cipher as [cbcMac] makes.
     */
    private suspend fun ctrXor(nonce: ByteArray, input: ByteArray, size: Int, output: ByteArray): ByteArray {
        var end = minOf(size, SEGMENT)
        val first = keyStream(nonce, 0, 1 + blocksIn(end))
        for (i in 0 until end) output[i] = (input[i].toInt() xor first[BLOCK + i].toInt()).toByte()
        while (end < size) {
            val start = end
            end = start + minOf(size - start, SEGMENT)
            val stream = keyStream(nonce, 1L + start / BLOCK, blocksIn(end - start))
            for (i in start until end) output[i] = (input[i].toInt() xor stream[i - start].toInt()).toByte()
        }
        return first.copyOf(BLOCK)
    }

    /** The key stream blocks of [count] counters from [first] on: A_i of RFC 3610 §2.3, encrypted. */
    private suspend fun keyStream(nonce: ByteArray, first: Long, count: Int): ByteArray {
        val counters = ByteArray(BLOCK * count)
        for (i in 0 until count) {
            val offset = BLOCK * i
            counters[offset] = (lengthFieldSize - 1).toByte()
            nonce.copyInto(counters, destinationOffset = offset + 1)
            writeBigEndian(first + i, counters, offset = offset + 1 + nonceLength, size = lengthFieldSize)
        }
        return block.encryptBlocks(counters)
    }

    private companion object {
        const val BLOCK = 16

        /** Whole blocks, and as much as an OSCORE message can have (AES-CCM-16-*). */
        const val SEGMENT = 1 shl 16

        /** How many blocks [size] bytes take, the last one padded. */
        fun blocksIn(size: Int): Int = size / BLOCK + if (size % BLOCK == 0) 0 else 1

        /** RFC 3610 §2.2: 2-byte length below 2^16 - 2^8, otherwise 0xFFFE followed by a 4-byte length. */
        fun encodeAadLength(length: Int): ByteArray =
            if (length < 0xFF00) {
                byteArrayOf((length ushr 8).toByte(), length.toByte())
            } else {
                byteArrayOf(
                    0xFF.toByte(), 0xFE.toByte(),
                    (length ushr 24).toByte(), (length ushr 16).toByte(), (length ushr 8).toByte(), length.toByte(),
                )
            }

        fun writeBigEndian(value: Long, target: ByteArray, offset: Int, size: Int) {
            var v = value
            for (i in offset + size - 1 downTo offset) {
                target[i] = (v and 0xFF).toByte()
                v = v ushr 8
            }
        }
    }
}

/** The longest message whose length fits the `L = 15 - nonceLength` bytes of RFC 3610 §2; for L >= 4 any [Int] does. */
internal fun ccmMaxMessageLength(nonceLength: Int): Int {
    val lengthFieldSize = 15 - nonceLength
    return if (lengthFieldSize < 4) (1 shl (8 * lengthFieldSize)) - 1 else Int.MAX_VALUE
}
