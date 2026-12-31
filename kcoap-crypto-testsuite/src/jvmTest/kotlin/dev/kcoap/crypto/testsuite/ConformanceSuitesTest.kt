package dev.kcoap.crypto.testsuite

import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.crypto.KemAlgorithm
import dev.kcoap.crypto.KemEncapsulation
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.pq.PostQuantumCryptoBackend
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * The abstract suites fail a backend that does not conform, and say why. On the JVM a suite's test runs to
 * completion when it is called, so its failure is an [AssertionError] here; on JS and Wasm it would be a
 * rejected promise.
 */
class ConformanceSuitesTest {
    @Test
    fun theConformanceSuiteNamesTheBackendAndEveryViolation() {
        val suite = object : CryptoBackendConformanceTest() {
            override fun createBackend(): CryptoBackend = object : CryptoBackend by DefaultCryptoBackend() {
                override suspend fun supports(algorithm: HashAlgorithm): Boolean = algorithm != HashAlgorithm.SHA_384
            }

            override fun backendName(backend: CryptoBackend): String = "LyingBackend"
        }

        val failure = assertFailsWith<AssertionError> { suite.everyHashRunsExactlyWhenSupported() }

        assertEquals(
            "LyingBackend breaks the capability contract:\n" +
                "HashAlgorithm.SHA_384: supports answered no, but its operations ran instead of throwing " +
                "UnsupportedAlgorithmException",
            failure.message,
        )
        suite.everyAeadRunsExactlyWhenSupported()
        suite.theCapabilityReportAnswersEveryQuestion()
    }

    /** A known-answer suite never passes vacuously: a backend without the algorithm fails it. */
    @Test
    fun theKnownAnswerSuitesFailABackendWithoutTheirAlgorithm() {
        for (test in testsOf(mlKemSuite { DefaultCryptoBackend() })) {
            assertContains(failureOf(test), "the backend supports no ML-KEM parameter set", message = test.name)
        }
        for (test in testsOf(mlDsaSuite { DefaultCryptoBackend() })) {
            assertContains(failureOf(test), "the backend supports no ML-DSA parameter set", message = test.name)
        }
    }

    @Test
    fun theKnownAnswerSuitesPassABackendThatConforms() {
        for (test in testsOf(mlKemSuite(::PostQuantumCryptoBackend))) test()
        for (test in testsOf(mlDsaSuite(::PostQuantumCryptoBackend))) test()
    }

    /** It passes everything that asks for a valid signature, or for no exception. */
    @Test
    fun aVerifierThatTakesEverySignatureIsNoticed() {
        val suite = mlDsaSuite { classical ->
            object : CryptoBackend by PostQuantumCryptoBackend(classical) {
                override suspend fun verify(
                    algorithm: SignatureAlgorithm,
                    publicKey: ByteArray,
                    data: ByteArray,
                    signature: ByteArray,
                ): Boolean = true
            }
        }
        for (test in listOf(
            suite::fips204SigVerMatchesAcvpVectors,
            suite::fips204VerifyRejectsModifiedAndMalformedSignatures,
            suite::fips204VerifyRejectsOtherEncodingsOfTheSameHint,
            suite::wycheproofSignaturesAtTheBoundsAreRejected,
        )) {
            assertFailsWith<AssertionError>(test.name) { test() }
        }
        suite.fips204SigGenMatchesAcvpVectors()
    }

    /** Its signatures verify, and it makes them with other randomness than it was given. */
    @Test
    fun aSignerWithRandomnessOfItsOwnIsNoticed() {
        val own = PostQuantumCryptoBackend(DefaultCryptoBackend())
        val suite = mlDsaSuite { classical ->
            object : CryptoBackend by PostQuantumCryptoBackend(classical) {
                override suspend fun sign(algorithm: SignatureAlgorithm, privateKey: PrivateKey, data: ByteArray) =
                    own.sign(algorithm, privateKey, data)
            }
        }
        assertFailsWith<AssertionError> { suite.fips204SigGenMatchesAcvpVectors() }
        assertFailsWith<AssertionError> { suite.wycheproofSignaturesOfRareValuesMatch() }
        suite.fips204SigVerMatchesAcvpVectors()
    }

    /** FIPS 203 §6.3: whoever sends a wrong ciphertext gets a secret like any other, and no sign that it was wrong. */
    @Test
    fun aDecapsulationThatGivesARejectionAwayIsNoticed() {
        val suite = mlKemSuite { classical ->
            val inner = PostQuantumCryptoBackend(classical)
            object : CryptoBackend by inner {
                private val sent = mutableListOf<ByteArray>()

                override suspend fun encapsulate(algorithm: KemAlgorithm, publicKey: ByteArray): KemEncapsulation =
                    inner.encapsulate(algorithm, publicKey).also { sent += it.ciphertext }

                override suspend fun decapsulate(privateKey: PrivateKey, ciphertext: ByteArray): ByteArray {
                    val isSent = sent.any { it.contentEquals(ciphertext) }
                    return if (isSent) inner.decapsulate(privateKey, ciphertext) else ByteArray(32)
                }
            }
        }
        assertFailsWith<AssertionError> { suite.fips203ImplicitRejectionMatchesAcvpVector() }
        assertFailsWith<AssertionError> { suite.wycheproofCiphertextsAreComparedToTheEnd() }
        suite.fips203KeyGenMatchesAcvpVectors()
    }

    private fun mlKemSuite(backend: (CryptoBackend) -> CryptoBackend) = object : MlKemConformanceTest() {
        override fun createBackend(): CryptoBackend = backend(DefaultCryptoBackend())
        override fun createBackend(random: ScriptedRandom): CryptoBackend = backend(drawingFrom(random))
    }

    private fun mlDsaSuite(backend: (CryptoBackend) -> CryptoBackend) = object : MlDsaConformanceTest() {
        override fun createBackend(): CryptoBackend = backend(DefaultCryptoBackend())
        override fun createBackend(random: ScriptedRandom): CryptoBackend = backend(drawingFrom(random))
    }

    private fun drawingFrom(random: ScriptedRandom): CryptoBackend = object : CryptoBackend by DefaultCryptoBackend() {
        override suspend fun randomBytes(size: Int): ByteArray = random.next(size)
    }

    private fun testsOf(suite: MlKemConformanceTest) = listOf(
        suite::fips203KeyGenMatchesAcvpVectors,
        suite::fips203SeedAndExpandedDecapsulationKeyAgree,
        suite::fips203EncapsulationMatchesAcvpVectors,
        suite::fips203ImplicitRejectionMatchesAcvpVector,
        suite::wycheproofCiphertextsAreComparedToTheEnd,
        suite::fips203ModulusCheckRejectsAcvpEncapsulationKey,
        suite::fips203HashCheckRejectsAcvpDecapsulationKey,
        suite::importRejectsADecapsulationKeyOfAnotherEncapsulationKey,
    )

    private fun testsOf(suite: MlDsaConformanceTest) = listOf(
        suite::fips204KeyGenMatchesAcvpVectors,
        suite::fips204SeedAndExpandedPrivateKeyAgree,
        suite::fips204SigGenMatchesAcvpVectors,
        suite::fips204SigVerMatchesAcvpVectors,
        suite::fips204VerifyRejectsModifiedAndMalformedSignatures,
        suite::fips204VerifyRejectsOtherEncodingsOfTheSameHint,
        suite::wycheproofSignaturesOfRareValuesMatch,
        suite::wycheproofSignaturesAtTheBoundsAreRejected,
        suite::importChecksThatThePrivateKeyBelongsToThePublicKey,
    )

    private fun failureOf(test: () -> Unit): String = assertFailsWith<AssertionError> { test() }.message.orEmpty()
}
