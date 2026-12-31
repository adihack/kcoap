package dev.kcoap.cose

import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.toCbor
import dev.kcoap.common.KcoapException
import dev.kcoap.cose.CoseException.Reason
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.UnsupportedAlgorithmException
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertSame
import kotlin.test.assertTrue

class CoseSign1Test {
    private val crypto = DefaultCryptoBackend()
    private val payload = "payload".encodeToByteArray()
    private val algorithms = mapOf(
        SignatureAlgorithm.ES256 to CoseCurve.P_256,
        SignatureAlgorithm.ES384 to CoseCurve.P_384,
        SignatureAlgorithm.EDDSA to CoseCurve.ED25519,
    )

    @Test
    fun everyAlgorithmSignsAndVerifiesUnderEitherOfItsNames() = runTest {
        for ((algorithm, curve) in algorithms) {
            val pair = crypto.generateKeyPair(algorithm.keyType)
            val key = coseKeyOf(pair, curve)
            for (id in listOf(null, algorithm.coseId, algorithm.fullySpecifiedCoseId)) {
                val headers = id?.let { CoseHeaders(CborMap(CoseHeader.ALG.toCbor() to it.toCbor())) } ?: CoseHeaders()
                val message = CoseSign1.sign(payload, pair.privateKey, crypto, headers)
                assertEquals((id ?: algorithm.coseId).toCbor(), message.headers.algorithm)
                for (isTagged in listOf(true, false)) {
                    val received = CoseSign1.decode(message.encode(isTagged))
                    assertContentEquals(payload, received.verify(key, crypto), "$algorithm as $id")
                }
            }
        }
    }

    /** The key says how the message is checked, and not the message. */
    @Test
    fun aMessageForAnotherAlgorithmThanTheKeysIsRefused() = runTest {
        val pairs = algorithms.map { (algorithm, curve) -> crypto.generateKeyPair(algorithm.keyType) to curve }
        for ((pair, curve) in pairs) {
            val message = CoseSign1.decode(CoseSign1.sign(payload, pair.privateKey, crypto).encode())
            for ((otherPair, otherCurve) in pairs) {
                if (otherCurve == curve) continue
                assertRefused(Reason.ALGORITHM, "$curve with $otherCurve") {
                    message.verify(coseKeyOf(otherPair, otherCurve), crypto)
                }
            }
        }
    }

    /** RFC 9053 §2: the type, `alg` and `key_ops` of the key have to allow it. */
    @Test
    fun rfc9053Section2AKeyThatIsNotForItIsRefused() = runTest {
        val pair = crypto.generateKeyPair(KeyType.ED25519)
        val message = CoseSign1.sign(payload, pair.privateKey, crypto)
        fun key(algorithm: Int? = null, operations: Set<Int>? = null, curve: CoseCurve = CoseCurve.ED25519) =
            CoseKey(CoseKeyType.OKP, curve, pair.publicKey, algorithm = algorithm, keyOperations = operations)
        assertContentEquals(payload, message.verify(key(algorithm = -8, operations = setOf(2)), crypto))
        assertContentEquals(payload, message.verify(key(algorithm = -19), crypto))
        val wrong = mapOf(
            "for ES256" to key(algorithm = -7),
            "for signing only" to key(operations = setOf(1)),
            "for nothing" to key(operations = emptySet()),
            "for key agreement" to key(curve = CoseCurve.X25519),
        )
        for ((name, wrongKey) in wrong) assertRefused(Reason.KEY, name) { message.verify(wrongKey, crypto) }
        assertRefused(Reason.AUTHENTICATION, "of somebody else") {
            message.verify(coseKeyOf(crypto.generateKeyPair(KeyType.ED25519), CoseCurve.ED25519), crypto)
        }
        val agreement = crypto.generateKeyPair(KeyType.X25519)
        assertFailsWith<IllegalArgumentException> { CoseSign1.sign(payload, agreement.privateKey, crypto) }
    }

    /** A key that is no point of its curve verifies nothing, and what the backend says about it stays inside. */
    @Test
    fun aKeyThatIsNoPointVerifiesNothing() = runTest {
        val pair = crypto.generateKeyPair(KeyType.P256)
        val message = CoseSign1.sign(payload, pair.privateKey, crypto)
        val noPoint = CoseKey(CoseKeyType.EC2, CoseCurve.P_256, ByteArray(32) { 1 }, ByteArray(32) { 2 })
        val failure = assertFailsWith<CoseException> { message.verify(noPoint, crypto) }
        assertTrue(failure.reason == Reason.KEY || failure.reason == Reason.AUTHENTICATION, "$failure")
    }

    @Test
    fun everyChangedByteIsNoticed() = runTest {
        val pair = crypto.generateKeyPair(KeyType.ED25519)
        val key = coseKeyOf(pair, CoseCurve.ED25519)
        val external = "context".encodeToByteArray()
        val headers = CoseHeaders(CborMap(CoseHeader.CONTENT_TYPE.toCbor() to 60.toCbor()))
        val bytes = CoseSign1.sign(payload, pair.privateKey, crypto, headers, external).encode()
        assertContentEquals(payload, CoseSign1.decode(bytes).verify(key, crypto, external))
        for (index in bytes.indices) {
            val changed = bytes.copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }
            assertFailsWith<KcoapException>("byte $index") {
                CoseSign1.decode(changed).verify(key, crypto, external)
            }
        }
        assertRefused(Reason.AUTHENTICATION, "no external data") { CoseSign1.decode(bytes).verify(key, crypto) }
    }

    /** RFC 9052 §4.2: "the payload is placed in the nil value" when it travels on its own. */
    @Test
    fun rfc9052Section4_2ADetachedPayloadIsGivenToTheVerifier() = runTest {
        val pair = crypto.generateKeyPair(KeyType.ED25519)
        val key = coseKeyOf(pair, CoseCurve.ED25519)
        val detached = CoseSign1.decode(CoseSign1.sign(payload, pair.privateKey, crypto, isDetached = true).encode())
        assertTrue(detached.isDetached)
        assertContentEquals(payload, detached.verify(key, crypto, detachedPayload = payload))
        assertRefused(Reason.CONTENT, "no payload") { detached.verify(key, crypto) }
        assertRefused(Reason.AUTHENTICATION, "another payload") {
            detached.verify(key, crypto, detachedPayload = ByteArray(1))
        }

        val attached = CoseSign1.sign(payload, pair.privateKey, crypto)
        assertFalse(attached.isDetached)
        assertRefused(Reason.CONTENT, "two payloads") { attached.verify(key, crypto, detachedPayload = payload) }
        val empty = CoseSign1.decode(CoseSign1.sign(ByteArray(0), pair.privateKey, crypto).encode())
        assertFalse(empty.isDetached, "an empty payload is one")
        assertEquals(0, empty.verify(key, crypto).size)
    }

    @Test
    fun headersNamingAnotherAlgorithmAreACallersMistake() = runTest {
        val pair = crypto.generateKeyPair(KeyType.ED25519)
        val es256 = CborMap(CoseHeader.ALG.toCbor() to (-7).toCbor())
        val eddsa = CborMap(CoseHeader.ALG.toCbor() to (-8).toCbor())
        for (headers in listOf(CoseHeaders(protected = es256), CoseHeaders(unprotected = eddsa))) {
            assertFailsWith<IllegalArgumentException>("$headers") {
                CoseSign1.sign(payload, pair.privateKey, crypto, headers)
            }
        }
    }

    /** What is given and what is returned stays the caller's: changing it changes no message. */
    @Test
    fun arraysAreCopied() = runTest {
        val pair = crypto.generateKeyPair(KeyType.ED25519)
        val key = coseKeyOf(pair, CoseCurve.ED25519)
        val given = payload.copyOf()
        val message = CoseSign1.sign(given, pair.privateKey, crypto)
        given.fill(0)
        message.verify(key, crypto).fill(0)
        assertContentEquals(payload, message.verify(key, crypto))
    }

    /** ADR 0011: one exception type, with the backend's as the cause; and a cancellation stays one. */
    @Test
    fun failuresOfTheBackendAreCoseExceptions() = runTest {
        val pair = crypto.generateKeyPair(KeyType.ED25519)
        val key = coseKeyOf(pair, CoseCurve.ED25519)
        val message = CoseSign1.sign(payload, pair.privateKey, crypto)
        val broken = IllegalStateException("the card was pulled")
        val failure = assertFailsWith<CoseException> { message.verify(key, FailingBackend(crypto) { throw broken }) }
        assertEquals(Reason.BACKEND, failure.reason)
        assertEquals("The crypto backend failed: the card was pulled", failure.message)
        assertSame<Throwable?>(broken, failure.cause)
        assertFailsWith<CancellationException> {
            message.verify(key, FailingBackend(crypto) { throw CancellationException("stop") })
        }
    }

    /** ML-DSA has one name for each parameter set, and its COSE_Key names it (draft-ietf-cose-dilithium). */
    @Test
    fun mlDsaIsRefusedByABackendWithoutIt() = runTest {
        val key = CoseKey(CoseKeyType.AKP, null, ByteArray(KeyType.ML_DSA_44.publicKeyLength), algorithm = -48)
        val headers = CborMap(CoseHeader.ALG.toCbor() to (-48).toCbor()).encode().toCbor()
        val bytes = CborArray(headers, CborMap(), payload.toCbor(), ByteArray(2420).toCbor()).encode()
        val lacking = FailingBackend(crypto) { throw UnsupportedAlgorithmException("ML_DSA_44") }
        assertRefused(Reason.ALGORITHM, "ML-DSA") { CoseSign1.decode(bytes).verify(key, lacking) }
    }

    private suspend fun assertRefused(reason: Reason, name: String, block: suspend () -> Unit) {
        val failure = assertFailsWith<CoseException>(name) { block() }
        assertEquals(reason, failure.reason, "$name: ${failure.message}")
    }

    private class FailingBackend(delegate: CryptoBackend, private val fail: () -> Nothing) : CryptoBackend by delegate {
        override suspend fun verify(
            algorithm: SignatureAlgorithm,
            publicKey: ByteArray,
            data: ByteArray,
            signature: ByteArray,
        ): Boolean = fail()

        override suspend fun sign(algorithm: SignatureAlgorithm, privateKey: PrivateKey, data: ByteArray): ByteArray =
            fail()
    }
}

/** The public key of [pair] as a COSE_Key on [curve]. */
internal fun coseKeyOf(pair: KeyPair, curve: CoseCurve, kid: ByteArray? = null): CoseKey {
    val raw = pair.publicKey
    if (curve != CoseCurve.P_256 && curve != CoseCurve.P_384) return CoseKey(CoseKeyType.OKP, curve, raw, kid = kid)
    val length = (raw.size - 1) / 2
    return CoseKey(CoseKeyType.EC2, curve, raw.copyOfRange(1, 1 + length), raw.copyOfRange(1 + length, raw.size), kid)
}
