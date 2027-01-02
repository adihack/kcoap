package dev.kcoap.crypto.testsuite

import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.AeadAuthenticationException
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.UnsupportedAlgorithmException
import dev.kcoap.crypto.testsuite.vectors.WYCHEPROOF_AGREEMENTS
import dev.kcoap.crypto.testsuite.vectors.WYCHEPROOF_SEALINGS
import dev.kcoap.crypto.testsuite.vectors.WYCHEPROOF_SIGNATURES
import kotlinx.coroutines.test.TestResult
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * What a `CryptoBackend` does with the input that breaks implementations: cases of Project Wycheproof, messages whose
 * length sits on a boundary, peer keys chosen to give a secret away, and key pairs that cannot work.
 *
 * [CryptoBackendConformanceTest] asks whether each algorithm is there and right on ordinary input; this suite asks
 * whether a peer can make it wrong. The two are apart so that a backend which passed the first one takes this one on
 * when it is ready. Its tests extend both, in the common source set:
 *
 * ```
 * class MyBackendHostileInputTest : HostileInputConformanceTest() {
 *     override fun createBackend(): CryptoBackend = MyBackend(DefaultCryptoBackend())
 * }
 * ```
 *
 * Algorithms the backend does not support are skipped, and so is what needs an imported private key on a backend that
 * refuses `importKeyPair` with `UnsupportedAlgorithmException`, as a key store may.
 */
public abstract class HostileInputConformanceTest {
    /** A new instance of the backend under test. */
    protected abstract fun createBackend(): CryptoBackend

    /** Every valid case opens and is reproduced; with one bit of its tag changed, and for every invalid one, nothing opens. */
    @Test
    public fun wycheproofSealingsOpenExactlyWhenValid(): TestResult = runTest {
        val backend = createBackend()
        var opened = 0
        for (case in WYCHEPROOF_SEALINGS.filter { backend.supports(it.algorithm) }) {
            val nonce = case.nonce.hex()
            val associatedData = case.associatedData.hex()
            val sealed = case.sealed.hex()
            val aead = backend.aead(case.algorithm, case.key.hex())
            if (case.isValid) {
                // In this order: JCA's ChaCha20 refuses to encrypt under the key and nonce it was last used with.
                assertHexEquals(case.sealed, aead.encrypt(nonce, case.plaintext.hex(), associatedData), "${case.name}: encrypt")
                assertHexEquals(case.plaintext, aead.decrypt(nonce, sealed, associatedData), "${case.name}: decrypt")
                opened++
            }
            val forged = if (case.isValid) sealed.flipped(sealed.lastIndex) else sealed
            assertFailsWith<AeadAuthenticationException>("${case.name}: a wrong tag") {
                aead.decrypt(nonce, forged, associatedData)
            }
        }
        assertTrue(opened > 0, "the backend supports no AEAD of the vectors")
    }

    /** A forged or malformed signature is a false, never an exception, or a caller would take it for a broken platform. */
    @Test
    public fun wycheproofSignaturesVerifyExactlyWhenValid(): TestResult = runTest {
        val backend = createBackend()
        for (case in WYCHEPROOF_SIGNATURES.filter { backend.supports(it.algorithm) }) {
            val message = case.message.hex()
            val isVerified = backend.verify(case.algorithm, case.publicKey.hex(), message, case.signature.hex())
            // The contract lets a platform reject what is signed over nothing, and never accept a forgery.
            if (message.isEmpty() && !isVerified) continue
            assertEquals(case.isValid, isVerified, "${case.name}: verify")
        }
    }

    /**
     * Every case gives its secret, or has a peer key that must be refused: a P-256 or P-384 point off the curve, with
     * which a peer learns the private key bit by bit, or an X25519 or X448 key of low order, whose secret is all
     * zeros and known to all (RFC 7748 §6.1, §6.2).
     */
    @Test
    public fun wycheproofAgreementsMatchOrAreRefused(): TestResult = runTest {
        val backend = createBackend()
        for (case in WYCHEPROOF_AGREEMENTS.filter { backend.supports(it.type) }) {
            val pair = importOrNull(backend, case.type, case.privateKey.hex(), case.publicKey.hex()) ?: continue
            val peer = case.peerPublicKey.hex()
            val expected = case.sharedSecret
            if (expected != null) {
                assertHexEquals(expected, backend.keyAgreement(pair.privateKey, peer), "${case.name}: keyAgreement")
            } else {
                assertRejects("${case.name}: keyAgreement") { backend.keyAgreement(pair.privateKey, peer) }
            }
            pair.privateKey.destroy()
        }
    }

    /**
     * The same on a generated key, for a backend that imports none, and for `verify`: a false there would call a key
     * that is none a forged signature.
     */
    @Test
    public fun aPublicKeyThatIsNoneIsRefusedByEveryOperation(): TestResult = runTest {
        val backend = createBackend()
        for ((type, cases) in WYCHEPROOF_AGREEMENTS.filter { it.sharedSecret == null }.groupBy { it.type }) {
            if (!backend.supports(type)) continue
            val pair = backend.generateKeyPair(type)
            for (case in cases) {
                assertRejects("${case.name}: keyAgreement") { backend.keyAgreement(pair.privateKey, case.peerPublicKey.hex()) }
            }
            val algorithm = SignatureAlgorithm.entries.firstOrNull { it.keyType == type }
            if (algorithm != null && backend.supports(algorithm)) {
                val message = byteArrayOf(1)
                val signature = backend.sign(algorithm, pair.privateKey, message)
                for (case in cases) {
                    assertRejects("${case.name}: verify") {
                        backend.verify(algorithm, case.peerPublicKey.hex(), message, signature)
                    }
                }
            }
            assertRejects("a truncated $type key: keyAgreement") {
                backend.keyAgreement(pair.privateKey, pair.publicKey.copyOf(type.publicKeyLength - 1))
            }
            pair.privateKey.destroy()
        }
    }

    /**
     * Messages and associated data around the blocks of AES and Poly1305, and around 0xFF00 bytes, where AES-CCM
     * writes the length of the associated data in another form (RFC 3610 §2.2).
     */
    @Test
    public fun aMessageOfAnyLengthRoundTrips(): TestResult = runTest {
        val backend = createBackend()
        for (algorithm in AeadAlgorithm.entries.filter { backend.supports(it) }) {
            val aead = backend.aead(algorithm, key(algorithm))
            var number = 0
            for (length in listOf(1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 257)) {
                assertRoundTrips(algorithm, aead, number++, length, associatedDataLength = 13)
                assertRoundTrips(algorithm, aead, number++, 13, associatedDataLength = length)
            }
            // One CCM is enough for these: they share their format, and a platform may take a call per block.
            if (!algorithm.isAesCcm || algorithm == AeadAlgorithm.AES_CCM_16_64_128) {
                for (length in listOf(0xFEFF, 0xFF00)) assertRoundTrips(algorithm, aead, number++, 1, associatedDataLength = length)
            }
        }
    }

    /**
     * The AES-CCM algorithms with a 13-byte nonce have a length field of two bytes, so they protect 65,535 bytes at
     * most (RFC 3610 §2.1; `AeadAlgorithm.maxPlaintextLength`). One byte more is refused: a length that wrapped around
     * would leave the message unprotected without a sign of it.
     */
    @Test
    public fun rfc3610Section2_1AMessageLongerThanItsLengthFieldIsRefused(): TestResult = runTest {
        val backend = createBackend()
        for (algorithm in AeadAlgorithm.entries.filter { it.maxPlaintextLength <= 0xFFFF && backend.supports(it) }) {
            val aead = backend.aead(algorithm, key(algorithm))
            if (algorithm == AeadAlgorithm.AES_CCM_16_64_128) {
                assertRoundTrips(algorithm, aead, 0, algorithm.maxPlaintextLength, associatedDataLength = 0)
            }
            val tooLong = ByteArray(algorithm.maxPlaintextLength + 1)
            assertRejects("$algorithm: a message of ${tooLong.size} bytes") {
                aead.encrypt(nonce(algorithm, 1), tooLong, ByteArray(0))
            }
        }
    }

    /**
     * What `importKeyPair` can tell without using the key: the length of either half, a P-256 or P-384 private key of
     * zero or not below the order n of the curve (SEC 1 v2 §3.2.1), and a public point off the curve.
     */
    @Test
    public fun importRefusesAKeyPairThatCannotWork(): TestResult = runTest {
        val backend = createBackend()
        for (type in WYCHEPROOF_AGREEMENTS.map { it.type }.distinct().filter { backend.supports(it) }) {
            val case = WYCHEPROOF_AGREEMENTS.first { it.type == type }
            val privateKey = case.privateKey.hex()
            val publicKey = case.publicKey.hex()
            val pair = importOrNull(backend, type, privateKey, publicKey) ?: continue
            assertContentEquals(publicKey, pair.publicKey, "$type: the public half of the pair")
            pair.privateKey.destroy()

            suspend fun assertRefused(what: String, privateKey: ByteArray, publicKey: ByteArray) =
                assertRejects("importKeyPair of a $type pair with $what") { backend.importKeyPair(type, privateKey, publicKey) }
            assertRefused("a private key a byte too long", byteArrayOf(1) + privateKey, publicKey)
            assertRefused("no private key", ByteArray(0), publicKey)
            assertRefused("a truncated public key", privateKey, publicKey.copyOf(publicKey.size - 1))
            assertRefused("a public key a byte too long", privateKey, publicKey + 0)
            val order = ORDERS[type] ?: continue
            assertRefused("the private key 0", ByteArray(privateKey.size), publicKey)
            assertRefused("the private key n", order.hex(), publicKey)
            assertRefused("a public key off the curve", privateKey, publicKey.flipped(publicKey.lastIndex))
        }
    }

    private suspend fun assertRoundTrips(
        algorithm: AeadAlgorithm,
        aead: Aead,
        number: Int,
        length: Int,
        associatedDataLength: Int,
    ) {
        val what = "$algorithm: $length bytes with $associatedDataLength of associated data"
        val nonce = nonce(algorithm, number)
        val plaintext = ByteArray(length) { it.toByte() }
        val associatedData = ByteArray(associatedDataLength) { (it + 1).toByte() }
        val sealed = aead.encrypt(nonce, plaintext, associatedData)
        assertEquals(length + algorithm.tagLength, sealed.size, what)
        assertContentEquals(plaintext, aead.decrypt(nonce, sealed, associatedData), what)
        // The last byte of each part is the one an implementation loses at a boundary.
        assertFailsWith<AeadAuthenticationException>("$what: a changed last byte") {
            aead.decrypt(nonce, sealed.flipped(length - 1), associatedData)
        }
        if (associatedDataLength > 0) {
            assertFailsWith<AeadAuthenticationException>("$what: a changed last byte of associated data") {
                aead.decrypt(nonce, sealed, associatedData.flipped(associatedDataLength - 1))
            }
        }
    }

    private fun key(algorithm: AeadAlgorithm): ByteArray = ByteArray(algorithm.keyLength) { (it + 1).toByte() }

    /** The [number]-th nonce: a platform may refuse to encrypt twice under one (JCA's GCM does). */
    private fun nonce(algorithm: AeadAlgorithm, number: Int): ByteArray =
        ByteArray(algorithm.nonceLength).also { it[it.lastIndex] = number.toByte() }

    /** The imported pair, or null when the backend imports no keys. */
    private suspend fun importOrNull(backend: CryptoBackend, type: KeyType, privateKey: ByteArray, publicKey: ByteArray): KeyPair? =
        try {
            backend.importKeyPair(type, privateKey, publicKey)
        } catch (_: UnsupportedAlgorithmException) {
            null
        }

    private companion object {
        /** The orders n of the base points: SEC 2 v2 §2.4.2 and §2.5.1. */
        val ORDERS = mapOf(
            KeyType.P256 to "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            KeyType.P384 to "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        )
    }
}
