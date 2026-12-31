package dev.kcoap.crypto.pq

import dev.kcoap.crypto.KeccakSponge
import dev.kcoap.crypto.KemAlgorithm
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.Shake256
import dev.kcoap.crypto.SoftwarePrivateKey
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse

/** Round trips, implicit rejection and the input checks of ML-KEM (FIPS 203 §7), for every parameter set. */
class MlKemTest {
    private val backend = PostQuantumCryptoBackend(DefaultCryptoBackend())

    /** `d || z` */
    private val seed = ByteArray(64) { (it * 7).toByte() }

    @Test
    fun aRoundTripGivesBothSidesTheSameSecret() = runTest {
        for (algorithm in KemAlgorithm.entries) {
            val type = algorithm.keyType
            val pair = backend.generateKeyPair(type)
            val expanded = backend.importKeyPair(type, expandedKey(type, pair.privateKey.encoded), pair.publicKey)

            val encapsulation = backend.encapsulate(algorithm, pair.publicKey)

            assertEquals(type.publicKeyLength, pair.publicKey.size, algorithm.name)
            assertEquals(type.seedLength, pair.privateKey.encoded.size, algorithm.name)
            assertEquals(type.expandedPrivateKeyLength, expanded.privateKey.encoded.size, algorithm.name)
            assertEquals(algorithm.ciphertextLength, encapsulation.ciphertext.size, algorithm.name)
            for (key in listOf(pair.privateKey, expanded.privateKey)) {
                val secret = backend.decapsulate(key, encapsulation.ciphertext)
                assertContentEquals(encapsulation.sharedSecret(), secret, algorithm.name)
            }
        }
    }

    /**
     * FIPS 203 Algorithm 18, lines 7 to 11: for a ciphertext with one changed bit the result is `J(z || c)`, not an
     * error. The first and the last byte of u and of v are changed, so the comparison looks at the whole ciphertext.
     */
    @Test
    fun aChangedCiphertextGivesTheSecretOfARejection() = runTest {
        for (algorithm in KemAlgorithm.entries) {
            val pair = scriptedBackend(seed).generateKeyPair(algorithm.keyType)
            val encapsulation = backend.encapsulate(algorithm, pair.publicKey)
            // v has 256 coefficients of 4 or 5 bits.
            val startOfV = algorithm.ciphertextLength - if (algorithm == KemAlgorithm.ML_KEM_1024) 160 else 128

            for (index in listOf(0, startOfV - 1, startOfV, algorithm.ciphertextLength - 1)) {
                for (bit in listOf(0, 7)) {
                    val changed = encapsulation.ciphertext.flipped(index, bit)

                    val secret = backend.decapsulate(pair.privateKey, changed)

                    val expected = Shake256.digest(seed.copyOfRange(32, 64) + changed, 32)
                    assertContentEquals(expected, secret, "$algorithm, byte $index")
                }
            }
        }
    }

    /** §7.2 and §7.3, the type checks: every length but the right one is refused. */
    @Test
    fun wrongLengthsAreRefused() = runTest {
        for (algorithm in KemAlgorithm.entries) {
            val type = algorithm.keyType
            val pair = scriptedBackend(seed).generateKeyPair(type)
            val ciphertext = backend.encapsulate(algorithm, pair.publicKey).ciphertext
            val dk = expandedKey(type, seed)

            for (wrong in wrongLengths(pair.publicKey)) {
                assertFailsWith<IllegalArgumentException> { backend.encapsulate(algorithm, wrong) }
                assertFailsWith<IllegalArgumentException> { backend.importKeyPair(type, seed, wrong) }
            }
            for (wrong in wrongLengths(ciphertext)) {
                assertFailsWith<IllegalArgumentException> { backend.decapsulate(pair.privateKey, wrong) }
            }
            for (wrong in wrongLengths(seed) + wrongLengths(dk)) {
                val key = SoftwarePrivateKey(type, wrong)
                assertFailsWith<IllegalArgumentException> { backend.decapsulate(key, ciphertext) }
                assertFailsWith<IllegalArgumentException> { backend.importKeyPair(type, wrong, pair.publicKey) }
            }
        }
    }

    /** §7.2, the modulus check: q - 1 is a coefficient, q and more is not, wherever it stands in the key. */
    @Test
    fun aCoefficientOfTheModulusOrMoreIsRefused() = runTest {
        for (algorithm in KemAlgorithm.entries) {
            val type = algorithm.keyType
            val publicKey = scriptedBackend(seed).generateKeyPair(type).publicKey
            val last = (publicKey.size - 32) * 2 / 3 - 1

            for (index in listOf(0, 1, 255, 256, last - 1, last)) {
                backend.encapsulate(algorithm, publicKey.withCoefficient(index, 0))
                backend.encapsulate(algorithm, publicKey.withCoefficient(index, ML_KEM_Q - 1))
                for (value in listOf(ML_KEM_Q, ML_KEM_Q + 1, 4095)) {
                    val invalid = publicKey.withCoefficient(index, value)
                    assertFailsWith<IllegalArgumentException> { backend.encapsulate(algorithm, invalid) }
                    assertFailsWith<IllegalArgumentException> { backend.importKeyPair(type, seed, invalid) }
                }
            }
        }
    }

    /** §7.3, the hash check, when a key is imported and when a stored one is used. */
    @Test
    fun anExpandedKeyWithADamagedEncapsulationKeyOrHashIsRefused() = runTest {
        for (algorithm in KemAlgorithm.entries) {
            val type = algorithm.keyType
            val publicKey = scriptedBackend(seed).generateKeyPair(type).publicKey
            val ciphertext = backend.encapsulate(algorithm, publicKey).ciphertext
            val dk = expandedKey(type, seed)
            val startOfEk = dk.size - 64 - publicKey.size

            for (index in listOf(startOfEk, dk.size - 65, dk.size - 64, dk.size - 33)) {
                val damaged = dk.flipped(index)
                assertFailsWith<IllegalArgumentException> { backend.importKeyPair(type, damaged, publicKey) }
                val stored = SoftwarePrivateKey(type, damaged)
                assertFailsWith<IllegalArgumentException> { backend.decapsulate(stored, ciphertext) }
            }
        }
    }

    /**
     * Import finds a private key that does not belong to the public key, and an expanded one whose parts do not belong
     * together although its hash is right: a changed s, one that is not reduced, and a changed t in both places.
     */
    @Test
    fun keysThatDoNotBelongTogetherAreRefused() = runTest {
        for (algorithm in KemAlgorithm.entries) {
            val type = algorithm.keyType
            val publicKey = scriptedBackend(seed).generateKeyPair(type).publicKey
            val dk = expandedKey(type, seed)
            val lastOfS = (publicKey.size - 32) * 2 / 3 - 1
            val otherKey = backend.generateKeyPair(type).publicKey
            val otherT = publicKey.flipped(0)

            assertFailsWith<IllegalArgumentException> { backend.importKeyPair(type, seed, otherKey) }
            assertFailsWith<IllegalArgumentException> { backend.importKeyPair(type, seed.flipped(31), publicKey) }
            assertFailsWith<IllegalArgumentException> { backend.importKeyPair(type, dk, otherKey) }
            for (index in listOf(0, lastOfS)) {
                val s = dk.coefficient(index)
                val changed = dk.withCoefficient(index, (s + 1) % ML_KEM_Q)
                assertFailsWith<IllegalArgumentException> { backend.importKeyPair(type, changed, publicKey) }
            }
            // The same s modulo q, which 12 bits can hold for the small ones only.
            val small = (0..lastOfS).first { dk.coefficient(it) + ML_KEM_Q <= 4095 }
            val notReduced = dk.withCoefficient(small, dk.coefficient(small) + ML_KEM_Q)
            assertFailsWith<IllegalArgumentException> { backend.importKeyPair(type, notReduced, publicKey) }
            val hash = KeccakSponge.sha3(32).apply { absorb(otherT) }.squeeze(32)
            val withOtherT = dk.copyOf(dk.size - 64 - publicKey.size) + otherT + hash + seed.copyOfRange(32, 64)
            assertFailsWith<IllegalArgumentException> { backend.importKeyPair(type, withOtherT, otherT) }
        }
    }

    /**
     * What key generation makes has no coefficient of s or of e = t - A * s further from zero than eta1. The first
     * coefficient of one of them is moved here step by step, and all that follows from it with it: exactly the keys that
     * leave it within eta1 are taken.
     */
    @Test
    fun theNoiseOfAnExpandedKeyIsWithinItsBound() = runTest {
        for ((type, eta1) in mapOf(KeyType.ML_KEM_512 to 3, KeyType.ML_KEM_768 to 2, KeyType.ML_KEM_1024 to 2)) {
            for (inS in listOf(true, false)) {
                val taken = (-2 * eta1..2 * eta1).count { shift ->
                    val dk = keyWithOtherNoise(type, shift, inS)
                    val publicKey = dk.copyOfRange(dk.size - 64 - type.publicKeyLength, dk.size - 64)
                    try {
                        backend.importKeyPair(type, dk, publicKey)
                        true
                    } catch (_: IllegalArgumentException) {
                        false
                    }
                }
                assertEquals(2 * eta1 + 1, taken, "$type, ${if (inS) "s" else "e"}")
            }
        }
    }

    /** The expanded key of [seed] with [shift] added to the first coefficient of s or of e: another key, with its hash. */
    private fun keyWithOtherNoise(type: KeyType, shift: Int, inS: Boolean): ByteArray {
        val dk = expandedKey(type, seed)
        val k = (dk.size - 96) / 768
        val polynomial = IntArray(N)
        fun add(index: Int, change: (Int) -> Int) {
            unpackBits(dk, 384 * index, width = 12, into = polynomial)
            for (i in polynomial.indices) polynomial[i] = (polynomial[i] + change(i)).mod(ML_KEM_Q)
            packBits(polynomial, width = 12, dk, 384 * index)
        }
        // The NTT of a constant has it in every other place (FIPS 203 Algorithm 9), and multiplies by it.
        add(if (inS) 0 else k) { i -> if (i % 2 == 0) shift else 0 }
        if (inS) {
            val rho = dk.copyOfRange(768 * k, 768 * k + 32)
            val entry = IntArray(N)
            for (row in 0 until k) {
                sampleNtt(KeccakSponge.shake128(), rho + byteArrayOf(0, row.toByte()), ByteArray(168), entry)
                add(k + row) { i -> shift * entry[i] }
            }
        }
        val hash = KeccakSponge.sha3(32).apply { absorb(dk, 384 * k, 384 * k + 32) }
        hash.squeeze(dk, 768 * k + 32, 32)
        return dk
    }

    /** The key keeps the encoding it was given, and the arguments of every operation stay as they were. */
    @Test
    fun argumentsAreLeftAlone() = runTest {
        val type = KeyType.ML_KEM_768
        val (seedBefore, dkBefore) = seed.copyOf() to expandedKey(type, seed)
        val dk = dkBefore.copyOf()
        val pair = scriptedBackend(seed).generateKeyPair(type)
        val publicKey = pair.publicKey

        assertContentEquals(seed, backend.importKeyPair(type, seed, publicKey).privateKey.encoded)
        val imported = backend.importKeyPair(type, dk, publicKey).privateKey
        val ciphertext = backend.encapsulate(KemAlgorithm.ML_KEM_768, publicKey).ciphertext
        val ciphertextBefore = ciphertext.copyOf()
        backend.decapsulate(imported, ciphertext)
        backend.decapsulate(pair.privateKey, ciphertext)

        assertContentEquals(seedBefore, seed)
        assertContentEquals(dkBefore, dk)
        assertContentEquals(dkBefore, imported.encoded)
        assertContentEquals(seedBefore, pair.privateKey.encoded)
        assertContentEquals(pair.publicKey, publicKey)
        assertContentEquals(ciphertextBefore, ciphertext)
    }

    @Test
    fun everyEncapsulationIsAnother() = runTest {
        val pair = backend.generateKeyPair(KeyType.ML_KEM_512)
        val a = backend.encapsulate(KemAlgorithm.ML_KEM_512, pair.publicKey)
        val b = backend.encapsulate(KemAlgorithm.ML_KEM_512, pair.publicKey)

        assertFalse(a.ciphertext.contentEquals(b.ciphertext))
        assertFalse(a.sharedSecret().contentEquals(b.sharedSecret()))
    }

    @Test
    fun aKeyOfAnotherBackendIsRefused() = runTest {
        val foreign = object : PrivateKey(KeyType.ML_KEM_512) {}
        assertFailsWith<IllegalArgumentException> { backend.decapsulate(foreign, ByteArray(768)) }
    }

    private fun expandedKey(type: KeyType, seed: ByteArray): ByteArray =
        checkNotNull(MlKem.of(type)).expand(seed, Secrets())

    private fun wrongLengths(right: ByteArray): List<ByteArray> =
        listOf(ByteArray(0), right.copyOf(1), right.copyOf(right.size - 1), right + byteArrayOf(0))

    /** Coefficient [index] of a vector in ByteEncode_12 at the start of the array. */
    private fun ByteArray.coefficient(index: Int): Int {
        val pair = (this[index * 3 / 2].toInt() and 0xFF) or ((this[index * 3 / 2 + 1].toInt() and 0xFF) shl 8)
        return if (index % 2 == 0) pair and 0xFFF else pair ushr 4
    }

    private fun ByteArray.withCoefficient(index: Int, value: Int): ByteArray = copyOf().also {
        val at = index * 3 / 2
        val shift = 4 * (index % 2)
        val pair = (this[at].toInt() and 0xFF) or ((this[at + 1].toInt() and 0xFF) shl 8)
        val changed = (pair and (0xFFF shl shift).inv()) or (value shl shift)
        it[at] = changed.toByte()
        it[at + 1] = (changed ushr 8).toByte()
    }
}
