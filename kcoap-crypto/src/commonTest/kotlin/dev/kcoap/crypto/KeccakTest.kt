package dev.kcoap.crypto

import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.vectors.KMAC256_SAMPLES
import dev.kcoap.crypto.vectors.SHA3_256_VECTORS
import dev.kcoap.crypto.vectors.SHA3_512_VECTORS
import dev.kcoap.crypto.vectors.SHAKE128_VECTORS
import dev.kcoap.crypto.vectors.SHAKE256_VECTORS
import dev.kcoap.crypto.vectors.ShakeVector
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class KeccakTest {
    /** FIPS 202 known answer: SHAKE256 of the empty message, 512 bits. */
    @Test
    fun shake256EmptyMessage() {
        assertEquals(
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f" +
                "d75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
            Shake256.digest(ByteArray(0), 64).toHex(),
        )
    }

    /** NIST CAVP: messages and outputs that end before, on and after a bound of the 136-byte block. */
    @Test
    fun shake256MatchesTheCavpVectors() {
        assertEquals(14, SHAKE256_VECTORS.size)
        for (v in SHAKE256_VECTORS) {
            assertEquals(v.output, Shake256.digest(v.message.hexToBytes(), v.output.length / 2).toHex(), v.name)
        }
    }

    @Test
    fun shake128MatchesTheCavpVectors() = assertMatches(SHAKE128_VECTORS, expected = 8) { KeccakSponge.shake128() }

    @Test
    fun sha3With256BitsMatchesTheCavpVectors() = assertMatches(SHA3_256_VECTORS, expected = 5) { KeccakSponge.sha3(32) }

    @Test
    fun sha3With512BitsMatchesTheCavpVectors() = assertMatches(SHA3_512_VECTORS, expected = 5) { KeccakSponge.sha3(64) }

    private fun assertMatches(vectors: List<ShakeVector>, expected: Int, sponge: () -> KeccakSponge) {
        assertEquals(expected, vectors.size)
        for (v in vectors) {
            val output = sponge().apply { absorb(v.message.hexToBytes()) }.squeeze(v.output.length / 2)
            assertEquals(v.output, output.toHex(), v.name)
        }
    }

    /** Input and output in pieces of any length, empty ones included, give what one call gives. */
    @Test
    fun piecesGiveWhatOneCallGives() {
        val random = Random(202)
        for (sponge in listOf(KeccakSponge.shake128(), KeccakSponge.shake256(), KeccakSponge.sha3(64))) {
            repeat(20) {
                val input = random.nextBytes(random.nextInt(600))
                val whole = sponge.apply { absorb(input) }.squeeze(500)
                sponge.wipe()

                forEachPiece(input.size, random) { offset, length -> sponge.absorb(input, offset, length) }
                val pieces = ByteArray(500)
                forEachPiece(pieces.size, random) { offset, length -> sponge.squeeze(pieces, offset, length) }
                sponge.wipe()

                assertContentEquals(whole, pieces, "input of ${input.size} bytes")
            }
        }
    }

    private fun forEachPiece(size: Int, random: Random, block: (offset: Int, length: Int) -> Unit) {
        var offset = 0
        while (offset < size) {
            val length = minOf(random.nextInt(200), size - offset)
            block(offset, length)
            offset += length
        }
    }

    /** Output ends the input: until [KeccakSponge.wipe] the sponge takes no more, and then it knows nothing of the old. */
    @Test
    fun aWipedSpongeStartsAgain() {
        val sponge = KeccakSponge.shake256()
        sponge.absorb(byteArrayOf(1, 2, 3))
        sponge.squeeze(200)
        assertFailsWith<IllegalStateException> { sponge.absorb(ByteArray(1)) }

        sponge.wipe()

        val data = ByteArray(300) { it.toByte() }
        sponge.absorb(data)
        assertContentEquals(Shake256.digest(data, 40), sponge.squeeze(40))
    }

    /** EDHOC gives them its keys (RFC 9528 §4.1), so the state that has absorbed one does not stay in memory. */
    @Test
    fun shake256AndKmac256WipeTheirSponge() {
        val key = ByteArray(64) { it.toByte() }
        val shake256 = KeccakSponge.shake256()
        val cshake256 = KeccakSponge.cshake256()

        Shake256.digest(shake256, key, 32)
        Kmac256.compute(cshake256, key, ByteArray(100), 32, ByteArray(0))

        assertContentEquals(KeccakSponge.shake256().squeeze(32), shake256.squeeze(32))
        assertContentEquals(KeccakSponge.cshake256().squeeze(32), cshake256.squeeze(32))
    }

    @Test
    fun aRangeOutsideTheArrayIsRefused() {
        val sponge = KeccakSponge.shake128()
        for ((offset, length) in listOf(-1 to 1, 0 to -1, 0 to 11, 10 to 1, 11 to 0, 5 to Int.MAX_VALUE)) {
            assertFailsWith<IllegalArgumentException> { sponge.absorb(ByteArray(10), offset, length) }
            assertFailsWith<IllegalArgumentException> { sponge.squeeze(ByteArray(10), offset, length) }
        }
        assertFailsWith<IllegalArgumentException> { KeccakSponge.sha3(20) }
    }

    /** A shorter output is a prefix of a longer one, across the 136-byte rate boundary. */
    @Test
    fun shake256OutputIsAPrefixStream() {
        val data = ByteArray(300) { it.toByte() }
        val long = Shake256.digest(data, 500)
        assertContentEquals(long.copyOf(17), Shake256.digest(data, 17))
        assertContentEquals(long.copyOf(136), Shake256.digest(data, 136))
        assertEquals(0, Shake256.digest(data, 0).size)
    }

    /** The KMAC256 samples #4 to #6 of NIST SP 800-185: with and without a customization, one block and several. */
    @Test
    fun kmac256MatchesTheNistSamples() {
        assertEquals(3, KMAC256_SAMPLES.size)
        for (v in KMAC256_SAMPLES) {
            val customization = v.customization.encodeToByteArray()
            val output = Kmac256.compute(v.key.hexToBytes(), v.data.hexToBytes(), v.output.length / 2, customization)
            assertEquals(v.output, output.toHex(), v.name)
        }
    }

    @Test
    fun encodingsFollowSp800185() {
        assertEquals("0100", Kmac256.leftEncode(0).toHex())
        assertEquals("0188", Kmac256.leftEncode(136).toHex())
        assertEquals("020100", Kmac256.leftEncode(256).toHex())
        assertEquals("0001", Kmac256.rightEncode(0).toHex())
        assertEquals("010002", Kmac256.rightEncode(256).toHex())
        assertFailsWith<IllegalArgumentException> { Kmac256.compute(ByteArray(0), ByteArray(0), -1) }
    }
}
