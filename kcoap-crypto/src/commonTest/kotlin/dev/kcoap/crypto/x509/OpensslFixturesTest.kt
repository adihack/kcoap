package dev.kcoap.crypto.x509

import dev.kcoap.common.hexToBytes
import dev.kcoap.crypto.CertificateRefusal
import dev.kcoap.crypto.CertificateValidation
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.ByteMutator
import kotlinx.coroutines.test.runTest
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant

/** [X509PathValidator] on chains that another implementation issued and judged ([OpensslFixtures]). */
class OpensslFixturesTest {
    private val backend = DefaultCryptoBackend()

    private val clock = object : Clock {
        override fun now(): Instant = Instant.parse("2026-12-25T02:00:00Z")
    }

    private fun validator(case: OpensslFixtures.Case) = X509PathValidator(
        backend, listOf(X509Certificate.parse(case.anchor.hexToBytes())), ExpectedIdentity.dnsName(case.host),
        setOf(KeyPurpose.SERVER_AUTH), clock,
    )

    /** What signed [case], which this platform's cryptography need not know: Ed25519 and ML-DSA are optional. */
    private suspend fun isVerifiable(case: OpensslFixtures.Case): Boolean {
        val issuers = (case.chain.drop(1) + case.anchor).map { X509Certificate.parse(it.hexToBytes()).keyType }
        return issuers.all { type -> backend.supports(SignatureAlgorithm.entries.first { it.keyType == type }) }
    }

    @Test
    fun opensslAndKcoapAgreeUnlessKcoapIsStricter() = runTest {
        for (case in OpensslFixtures.CASES) {
            val chain = case.chain.map { it.hexToBytes() }
            val answer = validator(case).validate(chain)
            if (case.refusal == null && isVerifiable(case)) {
                assertTrue(case.isTrustedByOpenssl, case.name)
                assertIs<CertificateValidation.Trusted>(answer, "${case.name}: $answer")
                assertContentEquals(chain.first(), answer.certificate.encoded, case.name)
            } else {
                assertIs<CertificateValidation.Refused>(answer, case.name)
                assertEquals(case.refusal ?: CertificateRefusal.UNSUPPORTED, answer.reason, "${case.name}: $answer")
            }
        }
    }

    /**
     * A chain from the network with random damage gets an answer and never an exception, and is never trusted. That holds
     * for the bytes no signature covers too, because the parser takes only one encoding of them. (An ECDSA signature
     * does have a second valid value, s for n - s, which chance does not find.)
     */
    @Test
    fun damagedChainsAreRefused() = runTest {
        val case = OpensslFixtures.CASES.first()
        val validator = validator(case)
        val chain = case.chain.map { it.hexToBytes() }
        assertIs<CertificateValidation.Trusted>(validator.validate(chain))
        val random = Random(5280)
        val reasons = mutableMapOf<CertificateRefusal, Int>()
        repeat(FUZZ_ITERATIONS) { round ->
            val damaged = chain.toMutableList()
            val index = random.nextInt(chain.size)
            // Half of the damage is a single bit, which leaves most certificates readable.
            damaged[index] =
                if (round % 2 == 0) chain[index].withOtherBit(random) else ByteMutator.mutate(chain[index], random)
            if (damaged[index].contentEquals(chain[index])) return@repeat
            val answer = assertIs<CertificateValidation.Refused>(validator.validate(damaged), "round $round")
            reasons[answer.reason] = (reasons[answer.reason] ?: 0) + 1
        }
        assertTrue(CertificateRefusal.UNREADABLE in reasons && CertificateRefusal.SIGNATURE in reasons, "$reasons")
    }

    private fun ByteArray.withOtherBit(random: Random): ByteArray = copyOf().also {
        val index = random.nextInt(it.size)
        it[index] = (it[index].toInt() xor (1 shl random.nextInt(8))).toByte()
    }

    private companion object {
        const val FUZZ_ITERATIONS = 4_000
    }
}
