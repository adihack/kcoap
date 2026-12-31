package dev.kcoap.crypto.testsuite

import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.SoftwarePrivateKey
import dev.kcoap.crypto.testsuite.vectors.ML_DSA_KEYGEN_VECTORS
import dev.kcoap.crypto.testsuite.vectors.ML_DSA_SIGGEN_VECTORS
import dev.kcoap.crypto.testsuite.vectors.ML_DSA_SIGVER_VECTORS
import dev.kcoap.crypto.testsuite.vectors.WYCHEPROOF_ML_DSA_SIGNATURES
import dev.kcoap.crypto.testsuite.vectors.WYCHEPROOF_ML_DSA_SIGNINGS
import kotlinx.coroutines.test.TestResult
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * FIPS 204 known-answer tests from NIST's ACVP vectors (github.com/usnistgov/ACVP-Server, commit 975de31e),
 * replayed through the public operations of any backend with ML-DSA: key generation from NIST's `ξ`, NIST's
 * signatures byte for byte, NIST's verdicts, and the checks on imported keys; and cases of Project Wycheproof for the
 * values that turn up too rarely for random tests. ML-DSA here is pure ML-DSA with an empty context, as COSE uses it
 * (RFC 9964 §5).
 *
 * A backend's tests extend it with two factories, as for [MlKemConformanceTest]. The suite signs NIST's
 * deterministic vectors with the hedged signer and a scripted `rnd` of 32 zero bytes, which is what the
 * deterministic variant is (FIPS 204 §3.4), so the backend needs no deterministic mode.
 *
 * The private keys are the seed or the expanded key of [KeyType] (`seedLength`, `expandedPrivateKeyLength`),
 * and the backend imports both with `importKeyPair`. A key pair whose parts do not belong together, `tr`
 * included ([SignatureAlgorithm.trLength]), is rejected with an exception other than
 * `UnsupportedAlgorithmException`. Parameter sets the backend does not support are skipped, but it must
 * support one.
 */
public abstract class MlDsaConformanceTest {
    /** A new instance of the backend under test, with its own randomness. */
    protected abstract fun createBackend(): CryptoBackend

    /**
     * A new instance of the backend under test that draws every random byte from [random], exactly as many as
     * FIPS 204 prescribes: the 32 bytes `ξ` for ML-DSA.KeyGen (Algorithm 1), the 32 bytes `rnd` for each hedged
     * ML-DSA.Sign (Algorithm 2).
     */
    protected abstract fun createBackend(random: ScriptedRandom): CryptoBackend

    /** FIPS 204 Algorithm 1 with NIST's `ξ`: the public key matches, and the private key is the seed or `sk`. */
    @Test
    public fun fips204KeyGenMatchesAcvpVectors(): TestResult = runTest {
        val supported = supportedParameterSets()
        for (vector in ML_DSA_KEYGEN_VECTORS.filter { it.algorithm in supported }) {
            val random = ScriptedRandom(vector.seed.hex())

            val pair = createBackend(random).generateKeyPair(vector.algorithm.keyType)

            assertHexEquals(vector.pk, pair.publicKey, vector.name)
            assertHoldsEncoding(pair.privateKey, vector.seed.hex(), vector.sk.hex(), vector.name)
            assertEquals(0, random.remaining, "${vector.name}: KeyGen draws exactly ξ")
        }
    }

    /**
     * The seed and NIST's expanded `sk` (FIPS 204 Algorithm 24) are the same key: their deterministic signatures
     * are identical, so `K`, `tr`, `s1`, `s2` and `t0` all agree.
     */
    @Test
    public fun fips204SeedAndExpandedPrivateKeyAgree(): TestResult = runTest {
        val supported = supportedParameterSets()
        for (vector in ML_DSA_KEYGEN_VECTORS.filter { it.algorithm in supported }) {
            val random = ScriptedRandom(DETERMINISTIC_RND, DETERMINISTIC_RND)
            val backend = createBackend(random)
            val type = vector.algorithm.keyType
            val fromSeed = backend.importKeyPair(type, vector.seed.hex(), vector.pk.hex())
            val expanded = backend.importKeyPair(type, vector.sk.hex(), vector.pk.hex())
            val message = vector.name.encodeToByteArray()

            val signature = backend.sign(vector.algorithm, fromSeed.privateKey, message)

            assertContentEquals(signature, backend.sign(vector.algorithm, expanded.privateKey, message), vector.name)
            assertEquals(0, random.remaining, "${vector.name}: each signature draws exactly rnd")
            assertTrue(backend.verify(vector.algorithm, vector.pk.hex(), message, signature), vector.name)
            assertHoldsEncoding(expanded.privateKey, null, vector.sk.hex(), vector.name)
        }
    }

    /**
     * FIPS 204 Algorithm 2, pure with an empty context: NIST's deterministic signatures (`rnd = {0}^32`) and its
     * hedged signature (with NIST's `rnd`), byte for byte. Each one also verifies (Algorithm 3).
     */
    @Test
    public fun fips204SigGenMatchesAcvpVectors(): TestResult = runTest {
        val supported = supportedParameterSets()
        for (vector in ML_DSA_SIGGEN_VECTORS.filter { it.algorithm in supported }) {
            val random = ScriptedRandom(vector.rnd?.hex() ?: DETERMINISTIC_RND)
            val backend = createBackend(random)
            val key = backend.importKeyPair(vector.algorithm.keyType, vector.sk.hex(), vector.pk.hex())

            val signature = backend.sign(vector.algorithm, key.privateKey, vector.message.hex())

            assertHexEquals(vector.signature, signature, vector.name)
            assertEquals(0, random.remaining, "${vector.name}: Sign draws exactly rnd")
            assertTrue(backend.verify(vector.algorithm, vector.pk.hex(), vector.message.hex(), signature), vector.name)
        }
    }

    /** FIPS 204 Algorithm 3 reaches NIST's verdict. */
    @Test
    public fun fips204SigVerMatchesAcvpVectors(): TestResult = runTest {
        val backend = createBackend()
        val supported = supportedParameterSets()
        for (vector in ML_DSA_SIGVER_VECTORS.filter { it.algorithm in supported }) {
            val isValid = backend.verify(
                vector.algorithm,
                publicKey = vector.pk.hex(),
                data = vector.message.hex(),
                signature = vector.signature.hex(),
            )
            assertEquals(vector.isValid, isValid, vector.name)
        }
    }

    /**
     * Changes to NIST's valid signatures are rejected with false, never an exception: the commitment `c~`, the
     * response `z`, a missing byte, an extra one at the end or between `z` and the hint, which a decoder that reads the
     * hint from the end would not see, and a hint encoding that HintBitUnpack (FIPS 204 Algorithm 21) refuses because
     * its last index count exceeds ω.
     */
    @Test
    public fun fips204VerifyRejectsModifiedAndMalformedSignatures(): TestResult = runTest {
        val backend = createBackend()
        val supported = supportedParameterSets()
        for (vector in ML_DSA_SIGGEN_VECTORS.filter { it.algorithm in supported }) {
            val pk = vector.pk.hex()
            val message = vector.message.hex()
            val signature = vector.signature.hex()
            val malformedHints = signature.copyOf().also { it[it.lastIndex] = 0xFF.toByte() }
            val (omega, k) = HINT_SIZES.getValue(vector.algorithm)
            val hint = signature.size - omega - k

            for (forged in listOf(
                signature.flipped(0),
                signature.flipped(signature.size / 2),
                signature + byteArrayOf(0),
                signature.copyOf(hint) + byteArrayOf(0) + signature.copyOfRange(hint, signature.size),
                signature.copyOf(signature.size - 1),
                malformedHints,
            )) {
                assertFalse(backend.verify(vector.algorithm, pk, message, forged), vector.name)
            }
            assertFalse(backend.verify(vector.algorithm, pk, message.flipped(0), signature), vector.name)
        }
    }

    /**
     * One hint has one encoding (FIPS 204 Algorithm 21), or anybody could make a second signature of a valid one. Each
     * of these says the same hint in another way, so only a check of the encoding rejects it.
     */
    @Test
    public fun fips204VerifyRejectsOtherEncodingsOfTheSameHint(): TestResult = runTest {
        val backend = createBackend()
        val supported = supportedParameterSets()
        for (vector in ML_DSA_SIGGEN_VECTORS.filter { it.algorithm in supported }) {
            // A signature ends with ω positions, 0 where there are fewer, and for each of k polynomials how many
            // positions there are up to its last one.
            val (omega, k) = HINT_SIZES.getValue(vector.algorithm)
            val signature = vector.signature.hex()
            val counts = signature.size - k
            val ends = signature.drop(counts).map { it.toInt() }
            val polynomial = ends.indices.first { ends[it] - (ends.getOrNull(it - 1) ?: 0) >= 2 }
            check(ends.last() < omega) { "${vector.name} has no room for another position" }
            val first = counts - omega + (ends.getOrNull(polynomial - 1) ?: 0)

            val others = mapOf(
                "two positions in another order" to signature.copyOf().also {
                    it[first] = signature[first + 1]
                    it[first + 1] = signature[first]
                },
                "a position twice" to signature.copyOf().also {
                    signature.copyInto(it, first + 1, first, counts - 1)
                    for (i in counts + polynomial until signature.size) it[i]++
                },
                "a byte after the last position" to signature.copyOf().also { it[counts - 1] = 1 },
            )
            for ((what, other) in others) {
                val isValid = backend.verify(vector.algorithm, vector.pk.hex(), vector.message.hex(), other)
                assertFalse(isValid, "${vector.name}: $what")
            }
        }
    }

    /**
     * Wycheproof's signatures that need a value next to a bound, a rare one in sampling or rounding, or many rounds,
     * compared by their digests.
     */
    @Test
    public fun wycheproofSignaturesOfRareValuesMatch(): TestResult = runTest {
        val supported = supportedParameterSets()
        for (vector in WYCHEPROOF_ML_DSA_SIGNINGS.filter { it.algorithm in supported }) {
            val backend = createBackend(ScriptedRandom(vector.rnd?.hex() ?: DETERMINISTIC_RND))
            val key = SoftwarePrivateKey(vector.algorithm.keyType, vector.privateKey.hex())
            val signature = backend.sign(vector.algorithm, key, vector.message.hex())
            assertHexEquals(vector.signatureSha256, backend.digest(HashAlgorithm.SHA_256, signature), vector.name)
        }
    }

    /** Wycheproof's signatures that are only just wrong: z exactly at its bound, a hint with too many ones. */
    @Test
    public fun wycheproofSignaturesAtTheBoundsAreRejected(): TestResult = runTest {
        val backend = createBackend()
        val supported = supportedParameterSets()
        for (vector in WYCHEPROOF_ML_DSA_SIGNATURES.filter { it.algorithm in supported }) {
            val signature = vector.signature.hex()
            val isValid = backend.verify(vector.algorithm, vector.publicKey.hex(), vector.message.hex(), signature)
            assertEquals(vector.isValid, isValid, vector.name)
        }
    }

    /**
     * Import takes NIST's seed and `sk` with their `pk`, leaves the caller's arrays alone, and refuses parts that
     * do not belong together: wrong lengths, a changed seed, `pk` or `sk`, and a changed `tr` (FIPS 204 Algorithm
     * 6, line 7), which leaves the public key the expanded key derives unchanged, so only a `tr` check catches it.
     */
    @Test
    public fun importChecksThatThePrivateKeyBelongsToThePublicKey(): TestResult = runTest {
        val backend = createBackend()
        val supported = supportedParameterSets()
        for (vector in ML_DSA_KEYGEN_VECTORS.filter { it.algorithm in supported }) {
            val type = vector.algorithm.keyType
            val (seed, pk, sk) = Triple(vector.seed.hex(), vector.pk.hex(), vector.sk.hex())
            // sk = ρ || K || tr || ...: tr starts after the 32-byte ρ and the 32-byte K (FIPS 204 Algorithm 24).
            val trOffset = 64
            val trLength = checkNotNull(vector.algorithm.trLength)

            backend.importKeyPair(type, seed, pk).privateKey.destroy()
            backend.importKeyPair(type, sk, pk).privateKey.destroy()

            assertHexEquals(vector.seed, seed, "${vector.name}: the caller's seed")
            assertHexEquals(vector.sk, sk, "${vector.name}: the caller's sk")
            val seedLength = checkNotNull(type.seedLength)
            val expandedLength = checkNotNull(type.expandedPrivateKeyLength)
            val refused = mapOf(
                "a short seed" to (ByteArray(seedLength - 1) to pk),
                "a short sk" to (sk.copyOf(expandedLength - 1) to pk),
                "a short pk" to (seed to pk.copyOf(type.publicKeyLength - 1)),
                "a changed seed" to (seed.flipped(0) to pk),
                "a changed pk" to (seed to pk.flipped(40)),
                "a changed sk" to (sk.flipped(0) to pk),
                "a changed tr" to (sk.flipped(trOffset + trLength - 1) to pk),
            )
            for ((what, keys) in refused) {
                assertRejects("${vector.name}: importing $what") {
                    backend.importKeyPair(type, keys.first, keys.second)
                }
            }
        }
    }

    /** The parameter sets the backend supports; a backend that extends this suite supports at least one. */
    private suspend fun supportedParameterSets(): Set<SignatureAlgorithm> {
        val backend = createBackend()
        val supported = ML_DSA.filter { backend.supports(it) }.toSet()
        assertTrue(supported.isNotEmpty(), "the backend supports no ML-DSA parameter set")
        return supported
    }

    private companion object {
        val ML_DSA = SignatureAlgorithm.entries.filter { it.trLength != null }

        /** ω and k (FIPS 204 §4, Table 1): the most positions in a hint, and its polynomials. */
        val HINT_SIZES = mapOf(
            SignatureAlgorithm.ML_DSA_44 to Pair(80, 4),
            SignatureAlgorithm.ML_DSA_65 to Pair(55, 6),
            SignatureAlgorithm.ML_DSA_87 to Pair(75, 8),
        )

        /** `rnd = {0}^32`: hedged signing with it is the deterministic variant (FIPS 204 §3.4). */
        val DETERMINISTIC_RND = ByteArray(32)
    }
}
