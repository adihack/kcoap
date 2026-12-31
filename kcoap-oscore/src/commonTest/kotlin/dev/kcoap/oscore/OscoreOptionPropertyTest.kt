package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.common.toHex
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.ByteMutator
import kotlinx.coroutines.test.runTest
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** The value of the OSCORE option (RFC 8613 §6.1): the only part of a protected message read before it is verified. */
class OscoreOptionPropertyTest {
    private val crypto = DefaultCryptoBackend()

    private fun randomValue(random: Random) = OscoreOptionValue(
        partialIv = if (random.nextInt(4) == 0) null else random.nextBytes(random.nextInt(1, 6)),
        kid = if (random.nextInt(4) == 0) null else random.nextBytes(random.nextInt(0, 14)),
        kidContext = if (random.nextBoolean()) null else random.nextBytes(listOf(0, 1, 8, 254, 255).random(random)),
    )

    @Test
    fun rfc8613Section6_1EncodingAndDecodingAreInverse() {
        val random = Random(0x05C2)
        repeat(3_000) {
            val value = randomValue(random)
            assertSame(value, OscoreOptionValue.decode(value.encode()), value.encode())
        }
    }

    /**
     * What decodes has the bytes it came in, so no two options mean the same. The one exception is the flag byte zero on
     * its own, which §6.1 has a sender leave out and which means nothing more than an empty option.
     */
    @Test
    fun rfc8613Section6_1OneValueHasOneEncoding() {
        val random = Random(0x05C3)
        var accepted = 0
        repeat(20_000) {
            val input = if (it % 2 == 0) {
                random.nextBytes(random.nextInt(0, 14))
            } else {
                ByteMutator.mutate(randomValue(random).encode(), random)
            }
            val value = try {
                OscoreOptionValue.decode(input)
            } catch (e: OscoreException) {
                assertEquals(OscoreError.DECODE_FAILED, e.error)
                return@repeat
            }
            accepted++
            assertContentEquals(if (input.contentEquals(byteArrayOf(0))) byteArrayOf() else input, value.encode())
        }
        assertTrue(accepted in 2_000..18_000, "both kinds are covered: $accepted accepted")
    }

    /**
     * A request holds with its own 'kid' (§8.2 step 2) and Partial IV (§5.4) only, although the server here has one
     * context for whatever 'kid' it is asked for. The 'kid context' is not in the AAD: it takes effect through the keys
     * of the context it selects (§3.2.1).
     */
    @Test
    fun rfc8613Section5_4ARequestWithAnotherOptionNeverVerifies() = runTest {
        val random = Random(0x05C4)
        val secret = ByteArray(16) { 5 }
        val client = ephemeralContext(SecurityContextParameters(secret, byteArrayOf(1, 2), byteArrayOf(3)), crypto)
        val request = CoapMessage.request(CoapCode.POST) {
            options { uriPath("door") }
            payload("open")
        }
        var compared = 0
        repeat(600) {
            // A server that saw nothing yet, so only the check of the message can refuse it.
            val server = ephemeralContext(SecurityContextParameters(secret, byteArrayOf(3), byteArrayOf(1, 2)), crypto)
            val protected = OscoreProtection.protectRequest(client, request).first
            val original = OscoreOptionValue.decode(protected.options.oscore!!)
            val mutated = ByteMutator.mutate(original.encode(), random)
            val forged = protected.toBuilder().apply { options { oscore(mutated) } }.build()
            val option = try {
                OscoreOptionValue.decode(mutated)
            } catch (_: OscoreException) {
                null
            }
            val isSame = option != null && option.kid.contentEquals(original.kid) &&
                option.partialIv.contentEquals(original.partialIv)
            if (isSame) {
                val received = OscoreProtection.unprotectRequest(forged) { _, _ -> server }
                assertEquals("open", received.message.payload.decodeToString())
            } else {
                assertFailsWith<OscoreException>(mutated.toHex()) {
                    OscoreProtection.unprotectRequest(forged) { _, _ -> server }
                }
                if (option != null) compared++
                // And the server still takes the genuine one: what does not verify leaves no trace (§7.4).
                OscoreProtection.unprotectRequest(protected) { _, _ -> server }
            }
        }
        assertTrue(compared > 100, "options that decode are among them: $compared")
    }

    private fun assertSame(expected: OscoreOptionValue, actual: OscoreOptionValue, encoded: ByteArray) {
        assertContentEquals(expected.partialIv, actual.partialIv, encoded.toHex())
        assertContentEquals(expected.kid, actual.kid, encoded.toHex())
        assertContentEquals(expected.kidContext, actual.kidContext, encoded.toHex())
    }
}
