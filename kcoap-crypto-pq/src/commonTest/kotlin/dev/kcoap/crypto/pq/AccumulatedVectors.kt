package dev.kcoap.crypto.pq

import dev.kcoap.common.toHex
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KeccakSponge
import dev.kcoap.crypto.KemAlgorithm
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlin.test.assertContentEquals
import kotlin.test.assertTrue

/*
 * Accumulated test vectors: thousands of operations with inputs from a SHAKE128 without input, whose outputs go into
 * another SHAKE128, so that one published digest stands for all of them. They reach values that turn up once in
 * thousands of coefficients, such as a hint for a coefficient next to q or a signature that needs many rounds.
 *
 * C2SP publishes the digests for ML-DSA (github.com/C2SP/CCTV, commit b88c4b20, ML-DSA/accumulated). Those for ML-KEM
 * there are of the draft of FIPS 203; Go's test of ML-KEM-768 has the ones of the standard (crypto/mlkem in Go 1.24,
 * TestAccumulated). Nobody seems to publish any for ML-KEM-512 and ML-KEM-1024: these are Bouncy Castle's
 * (AccumulatedVectorsJvmTest).
 */

/**
 * The digest of the ML-KEM vectors over [rounds] rounds of [backend]: of the encapsulation keys, the ciphertexts, their
 * secrets, and the secrets of random ciphertexts, which are those of a rejection.
 */
internal suspend fun accumulateMlKem(
    algorithm: KemAlgorithm,
    rounds: Int,
    backend: (CryptoBackend) -> CryptoBackend,
): String {
    val inputs = KeccakSponge.shake128()
    val outputs = KeccakSponge.shake128()
    val underTest = backend(randomFrom { inputs.squeeze(it) })
    repeat(rounds) { round ->
        val pair = underTest.generateKeyPair(algorithm.keyType)
        val encapsulation = underTest.encapsulate(algorithm, pair.publicKey)
        val ciphertext = encapsulation.ciphertext
        val secret = encapsulation.sharedSecret()
        assertContentEquals(secret, underTest.decapsulate(pair.privateKey, ciphertext), "$algorithm, round $round")
        val rejected = underTest.decapsulate(pair.privateKey, inputs.squeeze(algorithm.ciphertextLength))
        for (output in listOf(pair.publicKey, ciphertext, secret, rejected)) outputs.absorb(output)
    }
    return outputs.squeeze(32).toHex()
}

/** The digest of the ML-DSA vectors over [rounds] rounds of [backend]: public keys and signatures of no message. */
internal suspend fun accumulateMlDsa(
    algorithm: SignatureAlgorithm,
    rounds: Int,
    backend: (CryptoBackend) -> CryptoBackend,
): String {
    val inputs = KeccakSponge.shake128()
    val outputs = KeccakSponge.shake128()
    val generating = backend(randomFrom { inputs.squeeze(it) })
    val signing = backend(randomFrom { ByteArray(it) })
    val message = ByteArray(0)
    repeat(rounds) { round ->
        val pair = generating.generateKeyPair(algorithm.keyType)
        val signature = signing.sign(algorithm, pair.privateKey, message)
        assertTrue(signing.verify(algorithm, pair.publicKey, message, signature), "$algorithm, round $round")
        outputs.absorb(pair.publicKey)
        outputs.absorb(signature)
    }
    return outputs.squeeze(32).toHex()
}

private fun randomFrom(draw: (Int) -> ByteArray): CryptoBackend = object : CryptoBackend by DefaultCryptoBackend() {
    override suspend fun randomBytes(size: Int): ByteArray = draw(size)
}

internal val ML_KEM_AFTER_100_ROUNDS = mapOf(
    KemAlgorithm.ML_KEM_512 to "86b1b4703b8ffef6f7f3290c6dbce4ad954498a0673ded401a94828e8c519a59",
    KemAlgorithm.ML_KEM_768 to "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415",
    KemAlgorithm.ML_KEM_1024 to "800018fec3e2723f73f1d657fe239b4d5d8782efaade297e8cd448e54cc2ac00",
)

internal const val ML_KEM_768_AFTER_10_000_ROUNDS = "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc"

internal val ML_DSA_AFTER_100_ROUNDS = mapOf(
    SignatureAlgorithm.ML_DSA_44 to "d51148e1f9f4fa1a723a6cf42e25f2a99eb5c1b378b3d2dbbd561b1203beeae4",
    SignatureAlgorithm.ML_DSA_65 to "8358a1843220194417cadbc2651295cd8fc65125b5a5c1a239a16dc8b57ca199",
    SignatureAlgorithm.ML_DSA_87 to "8c3ad714777622b8f21ce31bb35f71394f23bc0fcf3c78ace5d608990f3b061b",
)

internal val ML_DSA_AFTER_10_000_ROUNDS = mapOf(
    SignatureAlgorithm.ML_DSA_44 to "e7fd21f6a59bcba60d65adc44404bb29a7c00e5d8d3ec06a732c00a306a7d143",
    SignatureAlgorithm.ML_DSA_65 to "5ff5e196f0b830c3b10a9eb5358e7c98a3a20136cb677f3ae3b90175c3ace329",
    SignatureAlgorithm.ML_DSA_87 to "80a8cf39317f7d0be0e24972c51ac152bd2a3e09bc0c32ce29dd82c4e7385e60",
)
