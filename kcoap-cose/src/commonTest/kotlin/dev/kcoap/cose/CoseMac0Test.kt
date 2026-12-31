package dev.kcoap.cose

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborBytes
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.toCbor
import dev.kcoap.common.KcoapException
import dev.kcoap.cose.CoseException.Reason
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class CoseMac0Test {
    private val crypto = DefaultCryptoBackend()
    private val payload = "payload".encodeToByteArray()

    private fun keyFor(algorithm: MacAlgorithm) = ByteArray(algorithm.keyLength) { it.toByte() }

    @Test
    fun everyAlgorithmAuthenticates() = runTest {
        for (algorithm in MacAlgorithm.entries) {
            val key = keyFor(algorithm)
            val message = CoseMac0.create(payload, key, algorithm, crypto)
            assertEquals(algorithm.coseId.toCbor(), message.headers.algorithm)
            for (isTagged in listOf(true, false)) {
                assertContentEquals(payload, CoseMac0.decode(message.encode(isTagged)).verify(key, algorithm, crypto))
            }
            assertEquals(algorithm, MacAlgorithm.fromCoseId(algorithm.coseId))
            assertRefused(Reason.AUTHENTICATION) { message.verify(ByteArray(key.size), algorithm, crypto) }
        }
        assertNull(MacAlgorithm.fromCoseId(7), "HMAC 512/512")
    }

    /** A forger who could choose HMAC 256/64 for a key of HMAC 256/256 would have to guess eight bytes, not 32. */
    @Test
    fun aShorterTagThanThatOfTheKeysAlgorithmIsRefused() = runTest {
        val key = keyFor(MacAlgorithm.HMAC_256_256)
        val short = CoseMac0.create(payload, key, MacAlgorithm.HMAC_256_64, crypto)
        assertRefused(Reason.ALGORITHM) { short.verify(key, MacAlgorithm.HMAC_256_256, crypto) }
        // The right first bytes of a tag, and too few of them.
        val whole = CoseMac0.create(payload, key, MacAlgorithm.HMAC_256_256, crypto)
        for (length in listOf(0, 1, 8, 31)) {
            assertRefused(Reason.AUTHENTICATION) {
                withTag(whole, length).verify(key, MacAlgorithm.HMAC_256_256, crypto)
            }
        }
        assertRefused(Reason.AUTHENTICATION) { withTag(short, 9).verify(key, MacAlgorithm.HMAC_256_64, crypto) }
    }

    /** RFC 9053 §3.1: the length of the key is checked, by either side. */
    @Test
    fun rfc9053Section3_1AKeyOfAnotherLengthIsACallersMistake() = runTest {
        val message = CoseMac0.create(payload, ByteArray(32), MacAlgorithm.HMAC_256_256, crypto)
        for (length in listOf(0, 8, 31, 33, 48)) {
            assertFailsWith<IllegalArgumentException>("$length") {
                CoseMac0.create(payload, ByteArray(length), MacAlgorithm.HMAC_256_256, crypto)
            }
            assertFailsWith<IllegalArgumentException>("$length") {
                message.verify(ByteArray(length), MacAlgorithm.HMAC_256_256, crypto)
            }
        }
    }

    @Test
    fun everyChangedByteIsNoticed() = runTest {
        val algorithm = MacAlgorithm.HMAC_256_64
        val key = keyFor(algorithm)
        val external = byteArrayOf(1, 2)
        val bytes = CoseMac0.create(payload, key, algorithm, crypto, externalAad = external).encode()
        for (index in bytes.indices) {
            val changed = bytes.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }
            assertFailsWith<KcoapException>("byte $index") {
                CoseMac0.decode(changed).verify(key, algorithm, crypto, external)
            }
        }
        assertRefused(Reason.AUTHENTICATION) { CoseMac0.decode(bytes).verify(key, algorithm, crypto) }
    }

    @Test
    fun rfc9052Section6_2ADetachedPayloadIsGivenToTheVerifier() = runTest {
        val algorithm = MacAlgorithm.HMAC_256_256
        val key = keyFor(algorithm)
        val bytes = CoseMac0.create(payload, key, algorithm, crypto, isDetached = true).encode()
        val detached = CoseMac0.decode(bytes)
        assertTrue(detached.isDetached)
        assertEquals("CoseMac0(CoseHeaders(protected=[1], unprotected=[]), detached bytes)", detached.toString())
        assertContentEquals(payload, detached.verify(key, algorithm, crypto, detachedPayload = payload))
        assertRefused(Reason.CONTENT) { detached.verify(key, algorithm, crypto) }
        val attached = CoseMac0.create(payload, key, algorithm, crypto)
        assertRefused(Reason.CONTENT) { attached.verify(key, algorithm, crypto, detachedPayload = payload) }
    }

    /** What is given and what is returned stays the caller's: changing it changes no message. */
    @Test
    fun arraysAreCopied() = runTest {
        val algorithm = MacAlgorithm.HMAC_256_256
        val key = keyFor(algorithm)
        val given = payload.copyOf()
        val message = CoseMac0.create(given, key, algorithm, crypto)
        given.fill(0)
        message.verify(key, algorithm, crypto).fill(0)
        assertContentEquals(payload, message.verify(key, algorithm, crypto))
        assertContentEquals(keyFor(algorithm), key)
    }

    /** [message] with a tag of [length] bytes: the start of its own, and zeros behind it. */
    private fun withTag(message: CoseMac0, length: Int): CoseMac0 {
        val parts = (Cbor.decode(message.encode(isTagged = false)) as CborArray).items
        val tag = (parts[3] as CborBytes).bytes.copyOf(length)
        return CoseMac0.decode(CborArray(parts[0], parts[1] as CborMap, parts[2], tag.toCbor()).encode())
    }

    private suspend fun assertRefused(reason: Reason, block: suspend () -> Unit) {
        val failure = assertFailsWith<CoseException> { block() }
        assertEquals(reason, failure.reason, failure.message)
    }
}
