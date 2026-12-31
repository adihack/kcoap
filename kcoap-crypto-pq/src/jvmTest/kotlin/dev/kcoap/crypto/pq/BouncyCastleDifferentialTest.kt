package dev.kcoap.crypto.pq

import dev.kcoap.common.toHex
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.crypto.KemAlgorithm
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.SoftwarePrivateKey
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.bc.BouncyCastleCryptoBackend
import kotlinx.coroutines.test.runTest
import kotlin.random.Random
import kotlin.random.nextInt
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.minutes

/**
 * [PostQuantumCryptoBackend] and Bouncy Castle, with the same random bytes: the same keys, ciphertexts, secrets and
 * signatures, bit for bit, each one taken by the other side, and the same answer to whatever is damaged. A round comes
 * from its seed, which a failure names.
 *
 * An expanded private key whose parts do not belong together is no valid input, and the standards do not say what
 * happens to it: this backend refuses all it can tell, and the test asks Bouncy Castle only about what both must check.
 */
class BouncyCastleDifferentialTest {
    @Test
    fun mlKem512() = mlKem(KemAlgorithm.ML_KEM_512)

    @Test
    fun mlKem768() = mlKem(KemAlgorithm.ML_KEM_768)

    @Test
    fun mlKem1024() = mlKem(KemAlgorithm.ML_KEM_1024)

    @Test
    fun mlDsa44() = mlDsa(SignatureAlgorithm.ML_DSA_44)

    @Test
    fun mlDsa65() = mlDsa(SignatureAlgorithm.ML_DSA_65)

    @Test
    fun mlDsa87() = mlDsa(SignatureAlgorithm.ML_DSA_87)

    @Test
    fun theSignatureOfManyRoundsIsBouncyCastles() = runTest {
        val vector = SignatureOfManyRounds
        val key = SoftwarePrivateKey(vector.algorithm.keyType, vector.seed)
        val signature = other { ByteArray(it) }.sign(vector.algorithm, key, vector.message)
        val digest = DefaultCryptoBackend().digest(HashAlgorithm.SHA_256, signature)
        assertEquals(vector.SIGNATURE_SHA256, digest.toHex())
    }

    private fun mlKem(algorithm: KemAlgorithm) = rounds(ML_KEM_ROUNDS, "$algorithm") { random ->
        val type = algorithm.keyType
        val seed = random.nextBytes(64)
        val (own, other) = bothKeyPairs(type, seed)
        val dk = expandWithBouncyCastle(type, seed)
        assertContentEquals(dk, checkNotNull(MlKem.of(type)).expand(seed, Secrets()), "dk")
        val keys = listOf(own.privateKey, own(random).importKeyPair(type, dk, own.publicKey).privateKey)

        val m = random.nextBytes(32)
        val encapsulation = own { m.copyOf() }.encapsulate(algorithm, own.publicKey)
        val expected = other { m.copyOf() }.encapsulate(algorithm, own.publicKey)
        assertContentEquals(expected.ciphertext, encapsulation.ciphertext, "ciphertext")
        assertContentEquals(expected.sharedSecret(), encapsulation.sharedSecret(), "secret")

        val ciphertexts = listOf(
            encapsulation.ciphertext,
            random.damage(encapsulation.ciphertext),
            random.nextBytes(algorithm.ciphertextLength),
        )
        for (ciphertext in ciphertexts) {
            val secret = other(random).decapsulate(other.privateKey, ciphertext)
            for (key in keys) assertContentEquals(secret, own(random).decapsulate(key, ciphertext), "decapsulated")
        }

        // Some of these fail the modulus check, and the others are keys nobody knows the private part of.
        val damagedKey = random.damage(own.publicKey)
        val byOwn = unlessRefused { own { m.copyOf() }.encapsulate(algorithm, damagedKey) }
        val byOther = unlessRefused { other { m.copyOf() }.encapsulate(algorithm, damagedKey) }
        assertContentEquals(byOther?.ciphertext, byOwn?.ciphertext, "ciphertext for a damaged public key")
        assertContentEquals(byOther?.sharedSecret(), byOwn?.sharedSecret(), "secret for a damaged public key")

        // A changed z changes the secret of a rejection only, so nobody can tell; a changed s can be told on import.
        val withOtherZ = SoftwarePrivateKey(type, random.damage(dk, dk.size - 32 until dk.size))
        for (ciphertext in ciphertexts) {
            val secret = other(random).decapsulate(withOtherZ, ciphertext)
            assertContentEquals(secret, own(random).decapsulate(withOtherZ, ciphertext), "with a changed z")
        }
        val startOfEk = dk.size - 64 - own.publicKey.size
        val withOtherS = random.damage(dk, 0 until startOfEk)
        assertNull(unlessRefused { own(random).importKeyPair(type, withOtherS, own.publicKey) }, "a changed s")
        val withOtherEk = SoftwarePrivateKey(type, random.damage(dk, startOfEk until dk.size - 32))
        assertNull(unlessRefused { own(random).decapsulate(withOtherEk, ciphertexts[0]) }, "a changed ek or H(ek)")
        assertNull(unlessRefused { other(random).decapsulate(withOtherEk, ciphertexts[0]) }, "a changed ek or H(ek)")
    }

    private fun mlDsa(algorithm: SignatureAlgorithm) = rounds(ML_DSA_ROUNDS, "$algorithm") { random ->
        val type = algorithm.keyType
        val seed = random.nextBytes(32)
        val (own, other) = bothKeyPairs(type, seed)
        val sk = expandWithBouncyCastle(type, seed)
        val expanded = own(random).importKeyPair(type, sk, own.publicKey).privateKey

        val message = random.nextBytes(random.nextInt(0..400))
        val rnd = random.nextBytes(32)
        val expected = other { rnd.copyOf() }.sign(algorithm, other.privateKey, message)
        assertContentEquals(expected, own { rnd.copyOf() }.sign(algorithm, own.privateKey, message), "signed by seed")
        assertContentEquals(expected, own { rnd.copyOf() }.sign(algorithm, expanded, message), "signed by sk")

        suspend fun assertVerdict(isValid: Boolean, what: String, key: ByteArray, data: ByteArray, sig: ByteArray) {
            assertEquals(isValid, own(random).verify(algorithm, key, data, sig), what)
            assertEquals(isValid, other(random).verify(algorithm, key, data, sig), "$what, by Bouncy Castle")
        }
        val hints = expected.size - 90 until expected.size
        assertVerdict(true, "the signature", own.publicKey, message, expected)
        assertVerdict(false, "another message", own.publicKey, message + byteArrayOf(1), expected)
        assertVerdict(false, "a changed public key", random.damage(own.publicKey), message, expected)
        assertVerdict(false, "a changed signature", own.publicKey, message, random.damage(expected))
        assertVerdict(false, "a changed hint", own.publicKey, message, random.damage(expected, hints))

        // sk = ρ || K || tr || s1 || s2 || t0
        val withOtherK = SoftwarePrivateKey(type, random.damage(sk, 32 until 64))
        val bySameKey = other { rnd.copyOf() }.sign(algorithm, withOtherK, message)
        assertContentEquals(bySameKey, own { rnd.copyOf() }.sign(algorithm, withOtherK, message), "with a changed K")
        val checked = mapOf("ρ" to (0 until 32), "tr" to (64 until 128), "s1, s2 or t0" to (128 until sk.size))
        for ((what, range) in checked) {
            val damaged = random.damage(sk, range)
            assertNull(unlessRefused { own(random).importKeyPair(type, damaged, own.publicKey) }, "a changed $what")
            val stored = SoftwarePrivateKey(type, damaged)
            assertNull(unlessRefused { own(random).sign(algorithm, stored, message) }, "a changed $what, stored")
        }
    }

    /** The same key pair, made by both sides from [seed]. */
    private suspend fun bothKeyPairs(type: KeyType, seed: ByteArray): Pair<KeyPair, KeyPair> {
        val own = own { seed.copyOf() }.generateKeyPair(type)
        val other = other { seed.copyOf() }.generateKeyPair(type)
        assertContentEquals(other.publicKey, own.publicKey, "public key")
        assertContentEquals(other.privateKey.encoded, own.privateKey.encoded, "private key")
        return own to other
    }

    private fun own(draw: (Int) -> ByteArray): CryptoBackend = backendDrawing(draw)

    private fun own(random: Random): CryptoBackend = own(random::nextBytes)

    private fun other(draw: (Int) -> ByteArray): CryptoBackend = BouncyCastleCryptoBackend(
        object : CryptoBackend by DefaultCryptoBackend() {
            override suspend fun randomBytes(size: Int): ByteArray = draw(size)
        },
    )

    private fun other(random: Random): CryptoBackend = other(random::nextBytes)

    private inline fun <T : Any> unlessRefused(block: () -> T): T? = try {
        block()
    } catch (_: IllegalArgumentException) {
        null
    }

    /** A copy of [bytes] with one to three changed bits, or one changed byte, in [range]. */
    private fun Random.damage(bytes: ByteArray, range: IntRange = bytes.indices): ByteArray {
        val copy = bytes.copyOf()
        do {
            if (nextBoolean()) {
                copy[nextInt(range)] = nextInt().toByte()
            } else {
                repeat(nextInt(1..3)) {
                    val index = nextInt(range)
                    copy[index] = (copy[index].toInt() xor (1 shl nextInt(8))).toByte()
                }
            }
        } while (copy.contentEquals(bytes))
        return copy
    }

    private fun rounds(count: Int, what: String, round: suspend (Random) -> Unit) = runTest(timeout = 5.minutes) {
        for (seed in 0 until count) {
            try {
                round(Random(seed))
            } catch (e: Throwable) {
                throw AssertionError("$what, seed $seed: ${e.message}", e)
            }
        }
    }

    private companion object {
        const val ML_KEM_ROUNDS = 1000
        const val ML_DSA_ROUNDS = 500
    }
}
