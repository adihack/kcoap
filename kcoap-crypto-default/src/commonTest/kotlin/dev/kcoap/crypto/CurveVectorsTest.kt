package dev.kcoap.crypto

import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.vectors.RFC7748_EXCHANGE_VECTORS
import dev.kcoap.crypto.vectors.RFC7748_ITERATION_VECTORS
import dev.kcoap.crypto.vectors.RFC7748_VECTORS
import dev.kcoap.crypto.vectors.RFC8032_VECTORS
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Every test vector of RFC 7748 and of RFC 8032 §7.1, on every target. X448 is not on every platform: its vectors run
 * where the backend says it has the curve, and the conformance suite checks that answer.
 */
class CurveVectorsTest {
    private val backend = DefaultCryptoBackend()

    /** The unclamped scalars and the u-coordinates with their unused bit set are taken as they are (RFC 7748 §5). */
    @Test
    fun rfc7748Section5_2SingleCalls() = runTest {
        assertEquals(4, RFC7748_VECTORS.size)
        for (v in RFC7748_VECTORS) {
            if (!backend.supports(v.type)) continue
            assertEquals(v.output, call(v.type, v.scalar.hex(), v.u.hex()).hex(), "${v.type} of ${v.scalar}")
        }
    }

    /** One iteration and a thousand; the RFC's million takes minutes. */
    @Test
    fun rfc7748Section5_2Iterations() = runTest {
        assertEquals(4, RFC7748_ITERATION_VECTORS.size)
        for (v in RFC7748_ITERATION_VECTORS) {
            if (!backend.supports(v.type)) continue
            var k = v.start.hex()
            var u = k
            repeat(v.count) {
                val next = call(v.type, k, u)
                u = k
                k = next
            }
            assertEquals(v.output, k.hex(), "${v.type} after ${v.count} iterations")
        }
    }

    @Test
    fun rfc7748Section6BothSidesOfTheExchange() = runTest {
        assertEquals(listOf(KeyType.X25519, KeyType.X448), RFC7748_EXCHANGE_VECTORS.map { it.type })
        for (v in RFC7748_EXCHANGE_VECTORS) {
            if (!backend.supports(v.type)) continue
            val alice = backend.importKeyPair(v.type, v.alicePrivate.hex(), v.alicePublic.hex())
            val bob = backend.importKeyPair(v.type, v.bobPrivate.hex(), v.bobPublic.hex())
            assertEquals(v.shared, backend.keyAgreement(alice.privateKey, bob.publicKey).hex(), "${v.type}, Alice")
            assertEquals(v.shared, backend.keyAgreement(bob.privateKey, alice.publicKey).hex(), "${v.type}, Bob")

            // The public keys themselves: X(a, base point).
            val basePoint = ByteArray(v.type.publicKeyLength).also { it[0] = if (v.type == KeyType.X25519) 9 else 5 }
            assertEquals(v.alicePublic, backend.keyAgreement(alice.privateKey, basePoint).hex(), "${v.type}, K_A")
            assertEquals(v.bobPublic, backend.keyAgreement(bob.privateKey, basePoint).hex(), "${v.type}, K_B")
        }
    }

    /**
     * The RFC's signatures verify everywhere, and not with any byte of the message or the signature changed. RFC 8032
     * signs without randomness, so a backend that signs alike twice makes the RFC's signature; one may hedge it with
     * randomness (Apple's CryptoKit does), and then its own signature must verify. Safari verifies none over the empty
     * message of TEST 1, which the contract of [CryptoBackend.verify] allows.
     */
    @Test
    fun rfc8032Section7_1Ed25519() = runTest {
        assertEquals(5, RFC8032_VECTORS.size)
        for (v in RFC8032_VECTORS) {
            val message = v.message.hex()
            val signature = v.signature.hex()
            val pair = backend.importKeyPair(KeyType.ED25519, v.privateKey.hex(), v.publicKey.hex())
            suspend fun verifies(message: ByteArray, signature: ByteArray) =
                backend.verify(SignatureAlgorithm.EDDSA, pair.publicKey, message, signature)

            val rejectsEmpty = message.isEmpty() && !verifies(message, signature)
            assertTrue(rejectsEmpty || verifies(message, signature), v.name)
            assertFalse(verifies(message + 0, signature), "${v.name}, a longer message")
            for (at in listOf(0, message.size / 2, message.lastIndex).filter { it in message.indices }.distinct()) {
                assertFalse(verifies(message.withBitChanged(at), signature), "${v.name}, message byte $at")
            }
            for (at in listOf(0, 31, 32, 63)) {
                assertFalse(verifies(message, signature.withBitChanged(at)), "${v.name}, signature byte $at")
            }

            val own = backend.sign(SignatureAlgorithm.EDDSA, pair.privateKey, message)
            assertEquals(!rejectsEmpty, verifies(message, own), "${v.name}, own signature")
            if (own contentEquals backend.sign(SignatureAlgorithm.EDDSA, pair.privateKey, message)) {
                assertContentEquals(signature, own, v.name)
            }
        }
    }

    /**
     * The X25519 or X448 function of any scalar. [CryptoBackend.importKeyPair] wants the public key of the scalar, which
     * the RFC does not give here.
     */
    private suspend fun call(type: KeyType, scalar: ByteArray, u: ByteArray): ByteArray =
        backend.keyAgreement(SoftwarePrivateKey(type, scalar), u)

    private fun ByteArray.withBitChanged(at: Int) = copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }
}
