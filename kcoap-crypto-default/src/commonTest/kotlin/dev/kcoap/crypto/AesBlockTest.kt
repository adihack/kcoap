package dev.kcoap.crypto

import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.backend.PlatformAesBlock
import dev.kcoap.crypto.vectors.RFC3610_VECTORS
import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.DelicateCryptographyApi
import dev.whyoleg.cryptography.algorithms.AES
import kotlinx.coroutines.test.runTest
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * The raw AES block under the common-code CCM, through both constructions: AES-ECB where the platform
 * has it, and AES-CTR on a zero block with the input as the counter, which WebCrypto uses.
 */
@OptIn(DelicateCryptographyApi::class)
class AesBlockTest {
    private val provider = CryptographyProvider.Default

    /** FIPS 197 Appendix C.1 to C.3: one block under 128, 192 and 256-bit keys. */
    private val fips197 = listOf(
        "000102030405060708090a0b0c0d0e0f" to "69c4e0d86a7b0430d8cdb78070b4c55a",
        "000102030405060708090a0b0c0d0e0f1011121314151617" to "dda97ca4864cdfe06eaf70a0ec0d7191",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" to "8ea2b7ca516745bfeafc49904b496089",
    )
    private val fips197Plaintext = "00112233445566778899aabbccddeeff"

    /** WebCrypto in Chrome has none, and no EDHOC suite needs them. */
    private suspend fun has192BitKeys(): Boolean = DefaultCryptoBackend().supports(AeadAlgorithm.A192GCM)

    @Test
    fun fips197AppendixCThroughTheBackendBlock() = runTest {
        for ((key, ciphertext) in fips197) {
            if (key.length == 48 && !has192BitKeys()) {
                assertFailsWith<UnsupportedAlgorithmException> { DefaultCryptoBackend().aesBlockCipher(key.hex()) }
                continue
            }
            val block = DefaultCryptoBackend().aesBlockCipher(key.hex())
            assertEquals(ciphertext, block.encryptBlock(fips197Plaintext.hex()).hex(), "${key.length * 4}-bit key")
        }
    }

    @Test
    fun fips197AppendixCThroughTheCtrConstruction() = runTest {
        for ((key, ciphertext) in fips197) {
            if (key.length == 48 && !has192BitKeys()) continue
            val block = PlatformAesBlock.fromCtr(provider.get(AES.CTR), key.hex())
            assertEquals(ciphertext, block.encryptBlock(fips197Plaintext.hex()).hex(), "${key.length * 4}-bit key")
        }
    }

    /**
     * Wherever the provider has ECB, both constructions agree. The whole input block is the counter, so
     * the edges of the counter range are included.
     */
    @Test
    fun ctrConstructionAgreesWithEcbOnRandomBlocks() = runTest {
        val ecbMode = provider.getOrNull(AES.ECB) ?: return@runTest // no ECB to compare with (WebCrypto)
        val random = Random(3610)
        for (keyLength in listOf(16, 24, 32)) {
            val key = random.nextBytes(keyLength)
            val ecb = PlatformAesBlock.fromEcb(ecbMode, key)
            val ctr = PlatformAesBlock.fromCtr(provider.get(AES.CTR), key)
            val blocks = List(32) { random.nextBytes(16) } + listOf(ByteArray(16), ByteArray(16) { -1 })
            for (block in blocks) {
                assertEquals(ecb.encryptBlock(block).hex(), ctr.encryptBlock(block).hex(), "$keyLength-byte key, ${block.hex()}")
            }
        }
    }

    /** Many blocks in one call of the platform give what they give one by one, however the cipher is built. */
    @Test
    fun manyBlocksInOneCallAreEncryptedLikeSingleOnes() = runTest {
        val random = Random(38_00)
        for (keyLength in listOf(16, 24, 32)) {
            if (keyLength == 24 && !has192BitKeys()) continue
            val key = random.nextBytes(keyLength)
            val ctr = provider.get(AES.CTR)
            val single = PlatformAesBlock.fromCtr(ctr, key)
            val oneByOne = AesBlockCipher { single.encryptBlock(it) }
            val ciphers = listOfNotNull(
                DefaultCryptoBackend().aesBlockCipher(key),
                PlatformAesBlock.create(provider, key),
                provider.getOrNull(AES.ECB)?.let { PlatformAesBlock.fromEcb(it, key) },
                PlatformAesBlock.fromCtr(ctr, key, provider.get(AES.CBC)),
                single,
            )
            for (count in listOf(0, 1, 2, 65)) {
                val blocks = random.nextBytes(16 * count)
                val state = random.nextBytes(16)
                val before = blocks.hex() + state.hex()
                for ((index, cipher) in ciphers.withIndex()) {
                    val clue = "cipher $index, $keyLength-byte key, $count blocks"
                    assertEquals(oneByOne.encryptBlocks(blocks).hex(), cipher.encryptBlocks(blocks).hex(), clue)
                    assertEquals(oneByOne.cbcMac(state, blocks).hex(), cipher.cbcMac(state, blocks).hex(), clue)
                }
                assertEquals(before, blocks.hex() + state.hex(), "The input is unchanged")
            }
        }
    }

    /**
     * Blocks that count up go to AES-CTR in one call. What it counts is what CCM counted, also over the edges of a
     * byte and of the sign, and past the last 32 bits, where the widths that platforms count with would differ.
     */
    @Test
    fun blocksThatCountUpAreEncryptedLikeSingleOnes() = runTest {
        val key = Random(6_5).nextBytes(16)
        val single = PlatformAesBlock.fromCtr(provider.get(AES.CTR), key)
        val oneByOne = AesBlockCipher { single.encryptBlock(it) }
        val prefix = "0102030405060708090a0b0c"
        val starts = listOf("00000000", "000000fe", "0000fffe", "7ffffffe", "fffffffd").map { prefix + it } +
            listOf("ffffffffffffffff".repeat(2), "00000000fffffffe".repeat(2), "0102030405060708fffffffffffffffe")
        fun next(block: ByteArray) = block.copyOf().also {
            var i = it.lastIndex
            while (i >= 0 && ++it[i] == 0.toByte()) i--
        }
        for (start in starts) {
            val run = generateSequence(start.hex(), ::next).take(5).toList()
            val gap = run.take(2) + run.drop(3)
            val back = run.reversed()
            val same = listOf(run[0], run[0], run[1])
            val otherPrefix = listOf(run[0], next(run[0]).also { it[0] = 7 }, run[2])
            // What a counter of 32 bits does after its highest value, and one of 64 or 128 does not.
            val wrapped = listOf(prefix + "ffffffff", prefix + "00000000").map { it.hex() }
            for ((index, blocks) in listOf(run, gap, back, same, otherPrefix, wrapped, run.take(1)).withIndex()) {
                val input = blocks.fold(ByteArray(0)) { all, block -> all + block }
                val clue = "$start, list $index"
                assertEquals(oneByOne.encryptBlocks(input).hex(), single.encryptBlocks(input).hex(), clue)
            }
        }
    }

    /** NIST SP 800-38A F.1.1 and F.2.1: four blocks under AES-128, by themselves and chained from an IV. */
    @Test
    fun nistSp800_38aAppendixFFourBlocks() = runTest {
        val blocks = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51" +
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
        val cipher = DefaultCryptoBackend().aesBlockCipher("2b7e151628aed2a6abf7158809cf4f3c".hex())

        val ecb = "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf" +
            "43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4"
        assertEquals(ecb, cipher.encryptBlocks(blocks.hex()).hex())
        val iv = "000102030405060708090a0b0c0d0e0f"
        assertEquals("3ff1caa1681fac09120eca307586e1a7", cipher.cbcMac(iv.hex(), blocks.hex()).hex())
    }

    @Test
    fun rfc3610VectorsThroughTheCtrConstruction() = runTest {
        for (v in RFC3610_VECTORS) {
            val block = PlatformAesBlock.fromCtr(provider.get(AES.CTR), v.key.hex())
            val ccm = AesCcm(block, tagLength = v.tagLength, nonceLength = v.nonce.length / 2)
            assertEquals(v.ciphertext, ccm.encrypt(v.nonce.hex(), v.plaintext.hex(), v.aad.hex()).hex(), v.name)
            assertEquals(v.plaintext, ccm.decrypt(v.nonce.hex(), v.ciphertext.hex(), v.aad.hex()).hex(), v.name)
        }
    }

    @Test
    fun rejectsWrongKeyAndBlockSizes() = runTest {
        assertFailsWith<IllegalArgumentException> { PlatformAesBlock.fromCtr(provider.get(AES.CTR), ByteArray(20)) }
        val block = PlatformAesBlock.create(provider, ByteArray(16))
        assertFailsWith<IllegalArgumentException> { block.encryptBlock(ByteArray(15)) }
        val ctr = PlatformAesBlock.fromCtr(provider.get(AES.CTR), ByteArray(16))
        assertFailsWith<IllegalArgumentException> { ctr.encryptBlock(ByteArray(17)) }
        for (cipher in listOf(block, ctr, AesBlockCipher { it.copyOf() })) {
            assertFailsWith<IllegalArgumentException> { cipher.encryptBlocks(ByteArray(33)) }
            assertFailsWith<IllegalArgumentException> { cipher.cbcMac(ByteArray(16), ByteArray(33)) }
            assertFailsWith<IllegalArgumentException> { cipher.cbcMac(ByteArray(15), ByteArray(32)) }
        }
    }
}
