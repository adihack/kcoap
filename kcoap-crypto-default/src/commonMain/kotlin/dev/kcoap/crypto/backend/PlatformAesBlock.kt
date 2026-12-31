package dev.kcoap.crypto.backend

import dev.kcoap.crypto.AesBlockCipher
import dev.kcoap.crypto.UnsupportedAlgorithmException
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.DelicateCryptographyApi
import dev.whyoleg.cryptography.algorithms.AES
import dev.whyoleg.cryptography.operations.IvCipher

/**
 * The AES encryption that the common-code CCM runs on, built from whichever AES modes the provider offers; the choice
 * is a capability check, the same code on every platform.
 *
 * - **AES-ECB** when the provider has it (JCA, CommonCrypto, OpenSSL): blocks in, blocks out, all of the CTR step of
 *   CCM in one call.
 * - **AES-CTR** when it does not (WebCrypto deliberately offers no ECB). CTR mode encrypts a block `P`
 *   as `P xor AES_K(counter)` (NIST SP 800-38A §6.5), so encrypting one all-zero block with the input
 *   block as the initial counter yields exactly `AES_K(input)`. Blocks that count up by one, as those of the CTR step
 *   of CCM do, take one call together, and any others one call each. The first 12 bytes of such a run are the same
 *   ([isCounterRun]), so the counter width that the platform uses, 32 bits or more, makes no difference.
 * - **AES-CBC** for the CBC-MAC step, which is its last block (NIST SP 800-38A §6.2), in one call as well. With padding,
 *   which WebCrypto always adds: the block of padding after the last one is dropped. Without CBC the step goes block by
 *   block.
 *
 * Either way the results are those of the raw AES permutation of FIPS 197, for CCM's CBC-MAC and CTR steps
 * (RFC 3610 §2), never a mode of operation on messages. A call costs more than a block of AES, since the JDK computes
 * the key schedule for each and WebCrypto's are asynchronous.
 *
 * A failure of the platform leaves as an [Exception]; `DefaultCryptoBackend.aesBlockCipher` finds out whether it
 * means that the platform lacks AES with that key length.
 */
@OptIn(DelicateCryptographyApi::class)
internal object PlatformAesBlock {
    private const val BLOCK_SIZE = 16

    /** Where the last 32 bits of a block begin. */
    private const val COUNTER_OFFSET = 12

    /** ECB when [provider] has it, otherwise the CTR construction, and CBC for the CBC-MAC when it has that. */
    suspend fun create(provider: CryptographyProvider, key: ByteArray): AesBlockCipher {
        val cbc = provider.getOrNull(AES.CBC)
        val ecb = provider.getOrNull(AES.ECB)
        if (ecb != null) return fromEcb(ecb, key, cbc)
        val ctr = provider.getOrNull(AES.CTR) ?: throw UnsupportedAlgorithmException("AES")
        return fromCtr(ctr, key, cbc)
    }

    suspend fun fromEcb(ecb: AES.ECB, key: ByteArray, cbc: AES.CBC? = null): AesBlockCipher {
        val algorithm = checkKey(key)
        val cipher = platformCall(algorithm) {
            ecb.keyDecoder().decodeFromByteArray(AES.Key.Format.RAW, key).cipher(padding = false)
        }
        val macCipher = cbcOf(cbc, algorithm, key)
        return object : MacCipher(algorithm, macCipher) {
            override suspend fun encryptBlock(block: ByteArray): ByteArray {
                checkBlock(block)
                return platformCall(algorithm) { cipher.encrypt(block) }
            }

            override suspend fun encryptBlocks(blocks: ByteArray): ByteArray {
                checkBlocks(blocks)
                if (blocks.isEmpty()) return ByteArray(0)
                return platformCall(algorithm) { cipher.encrypt(blocks) }
            }
        }
    }

    suspend fun fromCtr(ctr: AES.CTR, key: ByteArray, cbc: AES.CBC? = null): AesBlockCipher {
        val algorithm = checkKey(key)
        val cipher = platformCall(algorithm) { ctr.keyDecoder().decodeFromByteArray(AES.Key.Format.RAW, key).cipher() }
        val macCipher = cbcOf(cbc, algorithm, key)
        return object : MacCipher(algorithm, macCipher) {
            override suspend fun encryptBlock(block: ByteArray): ByteArray {
                checkBlock(block)
                return platformCall(algorithm) { cipher.encryptWithIv(iv = block, plaintext = ByteArray(BLOCK_SIZE)) }
            }

            override suspend fun encryptBlocks(blocks: ByteArray): ByteArray {
                checkBlocks(blocks)
                if (!isCounterRun(blocks)) return super.encryptBlocks(blocks)
                val first = blocks.copyOf(BLOCK_SIZE)
                return platformCall(algorithm) { cipher.encryptWithIv(iv = first, plaintext = ByteArray(blocks.size)) }
            }
        }
    }

    /**
     * Whether each of [blocks], of which there are some, is the one before it plus one, with nothing carried out of the
     * last 32 bits.
     */
    private fun isCounterRun(blocks: ByteArray): Boolean {
        if (blocks.isEmpty()) return false
        for (offset in BLOCK_SIZE until blocks.size step BLOCK_SIZE) {
            for (i in offset until offset + COUNTER_OFFSET) if (blocks[i] != blocks[i - BLOCK_SIZE]) return false
            val previous = counterAt(blocks, offset - BLOCK_SIZE)
            if (previous == -1 || counterAt(blocks, offset) != previous + 1) return false
        }
        return true
    }

    /** The last 32 bits of the block at [offset], where -1 is the highest value. */
    private fun counterAt(blocks: ByteArray, offset: Int): Int {
        var value = 0
        for (i in offset + COUNTER_OFFSET until offset + BLOCK_SIZE) {
            value = (value shl 8) or (blocks[i].toInt() and 0xFF)
        }
        return value
    }

    private suspend fun cbcOf(cbc: AES.CBC?, algorithm: String, key: ByteArray): IvCipher? = cbc?.let {
        platformCall(algorithm) { it.keyDecoder().decodeFromByteArray(AES.Key.Format.RAW, key).cipher(padding = true) }
    }

    /** The CBC-MAC by [cbc], or block by block without it. */
    private abstract class MacCipher(private val algorithm: String, private val cbc: IvCipher?) : AesBlockCipher {
        override suspend fun cbcMac(state: ByteArray, blocks: ByteArray): ByteArray {
            if (cbc == null || blocks.isEmpty()) return super.cbcMac(state, blocks)
            checkBlocks(blocks)
            checkBlock(state)
            val ciphertext = platformCall(algorithm) { cbc.encryptWithIv(iv = state, plaintext = blocks) }
            return ciphertext.copyOfRange(blocks.size - BLOCK_SIZE, blocks.size)
        }
    }

    /** Checks the key length and names the algorithm after it, as AES-128, AES-192 or AES-256. */
    fun checkKey(key: ByteArray): String {
        require(key.size == 16 || key.size == 24 || key.size == 32) { "Invalid AES key length: ${key.size}" }
        return "AES-${8 * key.size}"
    }

    private fun checkBlock(block: ByteArray) {
        require(block.size == BLOCK_SIZE) { "AES block must be $BLOCK_SIZE bytes, got ${block.size}" }
    }

    private fun checkBlocks(blocks: ByteArray) {
        require(blocks.size % BLOCK_SIZE == 0) { "${blocks.size} bytes are not whole AES blocks" }
    }
}
