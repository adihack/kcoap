package dev.kcoap.crypto.pq

import dev.kcoap.crypto.KeccakSponge
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** What an operation keeps in [Secrets] is gone when it is over (FIPS 203 §3.3, FIPS 204 §3.6.3). */
class SecretsTest {
    private val taken = mutableListOf<Secrets>()
    private val bytes = mutableListOf<ByteArray>()
    private val numbers = mutableListOf<IntArray>()
    private val sponges = mutableListOf<KeccakSponge>()

    @Test
    fun everyBufferIsWipedAtTheEnd() {
        val result = withSecrets { secrets ->
            fill(secrets)
            "result"
        }

        assertEquals("result", result)
        assertWiped()
    }

    /** A damaged key or ciphertext ends an operation in the middle. */
    @Test
    fun everyBufferIsWipedAfterAFailure() {
        assertFailsWith<IllegalArgumentException> {
            withSecrets { secrets ->
                fill(secrets)
                throw IllegalArgumentException("damaged")
            }
        }

        assertWiped()
    }

    /** The expanded key of a seed lies in such a buffer, and so is gone with the operation that expanded it. */
    @Test
    fun anExpandedKeyIsWipedWithItsOperation() {
        for (kem in MlKem.entries) {
            val secrets = Secrets()
            val dk = kem.expand(ByteArray(64) { it.toByte() }, secrets)
            assertTrue(dk.any { it != 0.toByte() })

            secrets.wipe()

            assertTrue(dk.all { it == 0.toByte() }, kem.name)
        }
    }

    private fun fill(secrets: Secrets) {
        taken += secrets
        bytes += secrets.bytes(40).also { it.fill(1) }
        numbers += secrets.numbers(300).also { it.fill(-1) }
        numbers += secrets.polynomial().also { it.fill(2) }
        numbers += secrets.polynomials(3).onEach { it.fill(3) }
        sponges += secrets.sponge(KeccakSponge.shake256()).also { it.absorb(byteArrayOf(1, 2, 3)) }
        sponges += secrets.sponge(KeccakSponge.shake128()).also { it.squeeze(5) }
        secrets.mask = -1
    }

    private fun assertWiped() {
        assertTrue(bytes.single().all { it == 0.toByte() })
        assertEquals(5, numbers.size)
        assertTrue(numbers.all { array -> array.all { it == 0 } })
        // A sponge does not show its state, but gives what a new one gives.
        assertContentEquals(KeccakSponge.shake256().squeeze(32), sponges[0].squeeze(32))
        assertContentEquals(KeccakSponge.shake128().squeeze(32), sponges[1].squeeze(32))
        assertEquals(0, taken.single().mask)
    }
}
