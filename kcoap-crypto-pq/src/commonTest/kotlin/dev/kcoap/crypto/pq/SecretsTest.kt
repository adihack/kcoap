package dev.kcoap.crypto.pq

import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.KeccakSponge
import dev.kcoap.crypto.SoftwarePrivateKey
import dev.kcoap.crypto.pq.vectors.ML_DSA_KEYS_OUT_OF_RANGE
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** What an operation keeps in [Secrets] is gone when it is over (FIPS 203 §3.3, FIPS 204 §3.6.3). */
class SecretsTest {
    @Test
    fun everyBufferIsWipedAtTheEnd() {
        val secrets = Secrets()

        val result = withSecrets(secrets) {
            fill(it)
            "result"
        }

        assertEquals("result", result)
        assertEquals(Buffers(listOf(40, 32), numbers = 5, sponges = 2), Buffers(secrets))
        assertWiped(secrets)
    }

    /** A damaged key or ciphertext ends an operation in the middle. */
    @Test
    fun everyBufferIsWipedAfterAFailure() {
        val secrets = Secrets()

        assertFailsWith<IllegalArgumentException> {
            withSecrets(secrets) {
                fill(it)
                throw IllegalArgumentException("damaged")
            }
        }

        assertWiped(secrets)
    }

    /**
     * Every buffer that ML-KEM-512 has to wipe, by its size. One that the code allocates without [Secrets] is missing
     * here, and nothing else would tell that it stays in memory.
     */
    @Test
    fun mlKemTakesItsBuffersFromSecrets() {
        val kem = MlKem.ML_KEM_512
        // ρ and σ, the seed and the bytes of the noise, dk; s, e and t; the sponges of G and of the noise.
        val expansion = Buffers(listOf(64, 33, 192, 1632), numbers = 2 + 2, sponges = 2)
        // The seed and the bytes of the noise; y, e and the sum of the products.
        val encryption = Buffers(listOf(33, 192), numbers = 2 + 2, sponges = 1)
        // m, K and r, the ciphertext made again; s and the sum of the products; the sponges of G and J.
        val decryption = Buffers(listOf(32, 64, 768), numbers = 2, sponges = 2)
        val seed = ByteArray(64) { it.toByte() }
        val expanded = kem.expand(seed, Secrets())

        val ek = assertTakes(expansion) { kem.generateKeyPair(seed, it) }.publicKey
        assertTakes(expansion) { kem.importKeyPair(seed, ek, it) }
        // s and e
        assertTakes(Buffers(emptyList(), numbers = 2 + 1, sponges = 0)) { kem.importKeyPair(expanded, ek, it) }
        // K and r
        val ciphertext = assertTakes(encryption + Buffers(listOf(64), numbers = 0, sponges = 0)) {
            kem.encapsulate(ek, ByteArray(32), it)
        }.ciphertext
        for ((key, needed) in listOf(seed to expansion, expanded to Buffers(emptyList(), numbers = 0, sponges = 0))) {
            val copy = Buffers(listOf(key.size), numbers = 0, sponges = 0)
            assertTakes(copy + needed + decryption + encryption) {
                kem.decapsulate(SoftwarePrivateKey(kem.keyType, key), ciphertext, it)
            }
        }
    }

    /** The same for ML-DSA-44, where s1, s2, t0, y, z, w, w1 and the hint have four polynomials each. */
    @Test
    fun mlDsaTakesItsBuffersFromSecrets() {
        val dsa = MlDsa.ML_DSA_44
        // ρ, ρ' and K, the seed of a polynomial, a block of the hash, K; the candidates, s1, s2 and t0.
        val expansion = Buffers(listOf(128, 66, 136, 32), numbers = 1 + 3 * 4, sponges = 1)
        // μ, ρ'' twice, a mask, w1, c~, the bytes of a challenge; y, z, w and its high bits, c, low bits, a product.
        val signing = Buffers(listOf(64, 64, 66, 576, 768, 32, 9), numbers = 4 * 4 + 3, sponges = 1)
        // tr, μ, w1, c~ twice, the bytes of the challenge; z, the hint, c, t1 and w.
        val verification = Buffers(listOf(64, 64, 768, 32, 32, 9), numbers = 2 * 4 + 3, sponges = 1)
        val seed = ByteArray(32) { it.toByte() }
        val key = SoftwarePrivateKey(dsa.keyType, seed)
        val message = byteArrayOf(1, 2, 3)

        val pk = assertTakes(expansion) { dsa.generateKeyPair(seed, it) }.publicKey
        assertTakes(expansion) { dsa.importKeyPair(seed, pk, it) }
        val signature = assertTakes(Buffers(listOf(32), numbers = 0, sponges = 0) + expansion + signing) {
            dsa.sign(key, message, ByteArray(32), it)
        }
        assertTrue(assertTakes(verification) { dsa.verify(pk, message, signature, it) })
        assertFalse(assertTakes(verification) { dsa.verify(pk, message, signature.flipped(0), it) })
        // An expanded key, which fails once it is decoded: its copy and K; s1, s2, t0 and a polynomial to compare.
        val damaged = SoftwarePrivateKey(dsa.keyType, ML_DSA_KEYS_OUT_OF_RANGE.first().privateKey.hexToBytes())
        assertTakes(Buffers(listOf(2560, 32), numbers = 3 * 4 + 1, sponges = 0)) {
            assertFailsWith<IllegalArgumentException> { dsa.sign(damaged, message, ByteArray(32), it) }
        }
    }

    /** Runs [operation] with [Secrets] of the test: it takes [expected] from them, and leaves nothing in it. */
    private fun <T> assertTakes(expected: Buffers, operation: (Secrets) -> T): T {
        val secrets = Secrets()
        val result = operation(secrets)
        assertEquals(expected.sorted(), Buffers(secrets).sorted())
        assertWiped(secrets)
        return result
    }

    private fun fill(secrets: Secrets) {
        secrets.bytes(40).fill(1)
        assertContentEquals(ByteArray(32) { 4 }, secrets.materialOf(SoftwarePrivateKey(KEY_TYPE, ByteArray(32) { 4 })))
        secrets.numbers(300).fill(-1)
        secrets.polynomial().fill(2)
        for (polynomial in secrets.polynomials(3)) polynomial.fill(3)
        secrets.sponge(KeccakSponge.shake256()).absorb(byteArrayOf(1, 2, 3))
        secrets.sponge(KeccakSponge.shake128()).squeeze(5)
        secrets.mask = -1
    }

    private fun assertWiped(secrets: Secrets) {
        assertTrue(secrets.bytes.all { array -> array.all { it == 0.toByte() } })
        assertTrue(secrets.numbers.all { array -> array.all { it == 0 } })
        // A sponge does not show its state, but gives what a new one gives.
        for (sponge in secrets.sponges) assertTrue(sponge.squeeze(32).toHex() in OUTPUTS_OF_NEW_SPONGES)
        assertEquals(0, secrets.mask)
    }

    /** The sizes of the arrays of bytes, and how many arrays of numbers and sponges there are. */
    private data class Buffers(val bytes: List<Int>, val numbers: Int, val sponges: Int) {
        constructor(secrets: Secrets) : this(secrets.bytes.map { it.size }, secrets.numbers.size, secrets.sponges.size)

        operator fun plus(other: Buffers) =
            Buffers(bytes + other.bytes, numbers + other.numbers, sponges + other.sponges)

        fun sorted() = copy(bytes = bytes.sorted())
    }

    private companion object {
        val KEY_TYPE = MlDsa.ML_DSA_44.keyType

        val OUTPUTS_OF_NEW_SPONGES = listOf(KeccakSponge.shake128(), KeccakSponge.shake256(), KeccakSponge.sha3(64))
            .map { it.squeeze(32).toHex() }
    }
}
