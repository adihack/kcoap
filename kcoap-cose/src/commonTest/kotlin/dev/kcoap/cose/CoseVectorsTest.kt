package dev.kcoap.cose

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.asInt
import dev.kcoap.cbor.asMap
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.cose.CoseException.Reason
import dev.kcoap.cose.vectors.CoseExample
import dev.kcoap.cose.vectors.ENCRYPT0_EXAMPLES
import dev.kcoap.cose.vectors.EXAMPLE_CONTENT
import dev.kcoap.cose.vectors.MAC0_EXAMPLES
import dev.kcoap.cose.vectors.SIGN1_EXAMPLES
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The COSE Working Group's examples of messages for one signer or recipient, among them those of RFC 9052 Appendix C
 * (C.2.1, C.4.1, C.4.2 and C.6.1). `tools/gen_cose_vectors.py` takes all that there are but for six, which it names,
 * and every one it takes is in a list below or has to verify, so none is left out unnoticed.
 */
class CoseVectorsTest {
    private val crypto = DefaultCryptoBackend()
    private val content = EXAMPLE_CONTENT.encodeToByteArray()

    /** Examples that verify elsewhere and not here, with what kcoap refuses in them. */
    private val unprotectedAlgorithm = listOf(
        "sign1-tests/sign-pass-01", "mac0-tests/mac-pass-01", "mac0-tests/mac-pass-02", "mac0-tests/mac-pass-03",
        "encrypted-tests/enc-pass-01", "encrypted-tests/enc-pass-03",
    )
    private val unsupportedAlgorithm = listOf(
        "ecdsa-examples/ecdsa-sig-04", // ES512 with a key on P-256
        "hmac-examples/HMac-enc-03", // HMAC 512/512
        "RFC8152/Appendix_C_6_1", // AES-MAC 256/64
        "cbc-mac-examples/cbc-mac-enc-01", "cbc-mac-examples/cbc-mac-enc-02", // AES-MAC 128/64 and 256/64
        "cbc-mac-examples/cbc-mac-enc-03", "cbc-mac-examples/cbc-mac-enc-04", // AES-MAC 128/128 and 256/128
    )

    /** Keys on P-521 and Ed448, which no COSE_Key of kcoap's has. */
    private val unsupportedKey = listOf("ecdsa-examples/ecdsa-sig-03", "eddsa-examples/eddsa-sig-02")

    /** Android 8, for one, has no ChaCha20-Poly1305, and Chrome's WebCrypto has no AES with a key of 192 bits. */
    private val missingSomewhere = listOf(AeadAlgorithm.CHACHA20_POLY1305, AeadAlgorithm.A192GCM)

    private fun List<CoseExample>.accepted() =
        filter { !it.mustFail && it.name !in unprotectedAlgorithm + unsupportedAlgorithm + unsupportedKey }

    /** Nine of the examples carry a countersignature, which is an unprotected parameter that kcoap does not know. */
    @Test
    fun everyExampleIsThere() {
        val examples = SIGN1_EXAMPLES + MAC0_EXAMPLES + ENCRYPT0_EXAMPLES
        assertEquals(70, examples.size)
        assertEquals(9, examples.accepted().count { it.name.startsWith("countersign") })
    }

    @Test
    fun rfc9052Section4SignedExamplesVerify() = runTest {
        val examples = SIGN1_EXAMPLES.accepted()
        assertEquals(9, examples.size)
        for (example in examples) {
            val message = CoseSign1.decode(example.message.hexToBytes())
            val payload = message.verify(publicKeyOf(example), crypto, example.externalAad.hexToBytes())
            assertEquals(EXAMPLE_CONTENT, payload.decodeToString(), example.name)
            assertEquals(example.structure, structureOf(example, message.headers), example.name)
            val isTagged = example.message.startsWith("d2")
            assertEquals(example.message, message.encode(isTagged).toHex(), example.name)
        }
    }

    /**
     * Ed25519 has one signature for a key and a message (RFC 8032 §5.1.6), so the example can be made again. A backend
     * may add randomness all the same, as Apple's CryptoKit does, and then its own message must verify.
     */
    @Test
    fun rfc9053Section2_2TheEdDsaExampleIsRecreated() = runTest {
        val example = SIGN1_EXAMPLES.single { it.name == "eddsa-examples/eddsa-sig-01" }
        val key = publicKeyOf(example)
        val pair = crypto.importKeyPair(key.curve!!.keyType, example.privateKey.hexToBytes(), key.rawPublicKey())
        val headers = CoseSign1.decode(example.message.hexToBytes()).headers
        val own = CoseSign1.sign(content, pair.privateKey, crypto, headers)
        assertEquals(EXAMPLE_CONTENT, own.verify(key, crypto).decodeToString())
        val again = CoseSign1.sign(content, pair.privateKey, crypto, headers)
        if (own.encode() contentEquals again.encode()) assertEquals(example.message, own.encode().toHex())
    }

    @Test
    fun rfc9052Section6MacExamplesVerifyAndAreRecreated() = runTest {
        val examples = MAC0_EXAMPLES.accepted()
        assertEquals(7, examples.size)
        for (example in examples) {
            val message = CoseMac0.decode(example.message.hexToBytes())
            val algorithm = checkNotNull(MacAlgorithm.fromCoseId(message.headers.algorithm!!.asInt()))
            val key = example.key.hexToBytes()
            val external = example.externalAad.hexToBytes()
            val payload = message.verify(key, algorithm, crypto, external)
            assertEquals(EXAMPLE_CONTENT, payload.decodeToString(), example.name)
            val again = CoseMac0.create(content, key, algorithm, crypto, message.headers, external)
            assertEquals(example.message, again.encode().toHex(), example.name)
            assertEquals(example.structure, structureOf(example, message.headers), example.name)
        }
    }

    @Test
    fun rfc9052Section5EncryptedExamplesDecryptAndAreRecreated() = runTest {
        val examples = ENCRYPT0_EXAMPLES.accepted()
        assertEquals(19, examples.size)
        for (example in examples) {
            val message = CoseEncrypt0.decode(example.message.hexToBytes())
            val algorithm = checkNotNull(AeadAlgorithm.fromCoseId(message.headers.algorithm!!.asInt()))
            if (!crypto.supports(algorithm)) {
                assertTrue(algorithm in missingSomewhere, "$algorithm is there on every platform")
                assertRefused(Reason.ALGORITHM, example, algorithm)
                continue
            }
            val key = example.key.hexToBytes()
            val external = example.externalAad.hexToBytes()
            val contextIv = example.contextIv.hexToBytes().takeIf { it.isNotEmpty() }
            val plaintext = message.decrypt(key, algorithm, crypto, external, contextIv)
            assertEquals(EXAMPLE_CONTENT, plaintext.decodeToString(), example.name)
            // The JDK's AES-GCM and ChaCha20-Poly1305 refuse a key and a nonce that they used last.
            if (algorithm.nonceLength == 12) CoseEncrypt0.encrypt(content, key, algorithm, crypto)
            val again = CoseEncrypt0.encrypt(content, key, algorithm, crypto, message.headers, external, contextIv)
            assertEquals(example.message, again.encode().toHex(), example.name)
            // The example of ChaCha20/Poly1305 prints a structure for "Encrypt1", a name of a draft. Its message has
            // the tag that comes from "Encrypt0" (RFC 9052 §5.3), as the line above shows.
            val structure = example.structure.replaceFirst("Encrypt1".hex(), "Encrypt0".hex())
            assertEquals(structure, structureOf(example, message.headers), example.name)
        }
    }

    /**
     * Examples that a receiver has to refuse: a wrong CBOR tag (01), a changed signature, MAC or tag (02), an algorithm
     * that is unknown (03 and 04), and a protected parameter added (06) or taken away (07).
     */
    @Test
    fun examplesOfDamagedMessagesAreRefused() = runTest {
        val examples = (SIGN1_EXAMPLES + MAC0_EXAMPLES + ENCRYPT0_EXAMPLES).filter { it.mustFail }
        assertEquals(20, examples.size)
        for (example in examples) {
            when {
                example.name.endsWith("fail-01") ->
                    assertFailsWith<CborException>(example.name) { contentOf(example, exampleAlgorithm(example)) }
                example.name.endsWith("fail-03") || example.name.endsWith("fail-04") ->
                    assertRefused(Reason.ALGORITHM, example)
                else -> assertRefused(Reason.AUTHENTICATION, example)
            }
        }
    }

    /**
     * RFC 9052 §3.1 wants `alg` authenticated "where the ability to do so exists". It does in a protected bucket, so
     * kcoap refuses these. What they would authenticate is still what kcoap computes, also for the empty map in
     * `*-pass-01`, which enters the structures as an empty string (§4.4, §5.3, §6.3).
     */
    @Test
    fun rfc9052Section3_1AnUnprotectedAlgorithmIsRefused() = runTest {
        for (name in unprotectedAlgorithm) {
            val example = (SIGN1_EXAMPLES + MAC0_EXAMPLES + ENCRYPT0_EXAMPLES).single { it.name == name }
            assertRefused(Reason.ALGORITHM, example)
            assertEquals(example.structure, structureOf(example, headersOf(example)), example.name)
        }
    }

    @Test
    fun examplesOfAlgorithmsThatKcoapLacksAreRefused() = runTest {
        for (name in unsupportedAlgorithm) {
            val example = (SIGN1_EXAMPLES + MAC0_EXAMPLES).single { it.name == name }
            assertRefused(Reason.ALGORITHM, example)
            assertEquals(example.structure, structureOf(example, headersOf(example)), example.name)
        }
        for (name in unsupportedKey) {
            val example = SIGN1_EXAMPLES.single { it.name == name }
            assertFailsWith<CborException>(name) { publicKeyOf(example) }
            assertEquals(example.structure, structureOf(example, headersOf(example)), example.name)
        }
    }

    private suspend fun assertRefused(
        reason: Reason,
        example: CoseExample,
        algorithm: Any? = exampleAlgorithm(example),
    ) {
        val failure = assertFailsWith<CoseException>(example.name) { contentOf(example, algorithm) }
        assertEquals(reason, failure.reason, "${example.name}: ${failure.message}")
    }

    /** The algorithm that the example's key is for, which a damaged message does not say. */
    private fun exampleAlgorithm(example: CoseExample): Any? = when (example) {
        in MAC0_EXAMPLES -> MacAlgorithm.HMAC_256_256
        in ENCRYPT0_EXAMPLES -> AeadAlgorithm.A128GCM
        else -> null
    }

    private suspend fun contentOf(example: CoseExample, algorithm: Any?): ByteArray {
        val bytes = example.message.hexToBytes()
        val external = example.externalAad.hexToBytes()
        val key = example.key.hexToBytes()
        return when (algorithm) {
            // Some keys are for an algorithm that is not there, and of another length.
            is MacAlgorithm -> CoseMac0.decode(bytes).verify(key.copyOf(32), algorithm, crypto, external)
            is AeadAlgorithm -> CoseEncrypt0.decode(bytes).decrypt(key, algorithm, crypto, external)
            else -> CoseSign1.decode(bytes).verify(publicKeyOf(example), crypto, external)
        }
    }

    private fun headersOf(example: CoseExample): CoseHeaders {
        val bytes = example.message.hexToBytes()
        return when (example) {
            in MAC0_EXAMPLES -> CoseMac0.decode(bytes).headers
            in ENCRYPT0_EXAMPLES -> CoseEncrypt0.decode(bytes).headers
            else -> CoseSign1.decode(bytes).headers
        }
    }

    private fun structureOf(example: CoseExample, headers: CoseHeaders): String {
        val protected = headers.encodeProtected()
        val external = example.externalAad.hexToBytes()
        return when (example) {
            in MAC0_EXAMPLES -> CoseStructures.macStructure(protected, external, content)
            in ENCRYPT0_EXAMPLES -> CoseStructures.encStructure(protected, external)
            else -> CoseStructures.sigStructure(protected, external, content)
        }.toHex()
    }

    private fun String.hex(): String = encodeToByteArray().toHex()

    private fun publicKeyOf(example: CoseExample): CoseKey =
        CoseKey.fromCbor(Cbor.decode(example.key.hexToBytes()).asMap())
}
