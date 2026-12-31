package dev.kcoap.crypto

import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.vectors.KMAC256_SAMPLES
import dev.kcoap.crypto.vectors.SHAKE256_VECTORS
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
