package dev.kcoap.cose

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborBool
import dev.kcoap.cbor.CborBytes
import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborInt
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborNull
import dev.kcoap.cbor.CborText
import dev.kcoap.cbor.CborValue
import dev.kcoap.cbor.toCbor
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.cose.vectors.ENCRYPT0_EXAMPLES
import dev.kcoap.cose.vectors.MAC0_EXAMPLES
import dev.kcoap.cose.vectors.SIGN1_EXAMPLES
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.ByteMutator
import kotlinx.coroutines.test.runTest
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * Hostile COSE_Keys, CWT Claims Sets and tokens, which arrive inside an EDHOC credential before its sender is
 * authenticated: they decode, or fail with [CborException] and with nothing else, and what decodes means the same when
 * it is encoded again. The seeds are fixed, so a failure reproduces.
 */
class CoseFuzzTest {
    // CRED_R of RFC 9529 §3.3, a P-256 key: { sub, cnf: { COSE_Key } }.
    private val p256Claims = (
        "a2026b6578616d706c652e65647508a101a50102024132200121" +
            "5820bbc34960526ea4d32e940cad2a234148ddc21791a12afbcbac93622046dd44f0" +
            "2258204519e257236b2a0ce2023f0931f1f386ca7afda64fcde0108c224c51eabf6072"
        ).hexToBytes()
    private val okpClaims = CwtClaimsSet(
        "client", CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, ByteArray(32) { 9 }, kid = byteArrayOf(1)),
    ).encoded
    private val fullClaims = CborMap(
        1.toCbor() to "issuer".toCbor(),
        2.toCbor() to "subject".toCbor(),
        3.toCbor() to CborArray("one".toCbor(), "two".toCbor()),
        4.toCbor() to 1_900_000_000L.toCbor(),
        5.toCbor() to 1_600_000_000L.toCbor(),
        6.toCbor() to (-1).toCbor(),
        8.toCbor() to CborMap(1.toCbor() to CoseKey(CoseKeyType.OKP, CoseCurve.X25519, ByteArray(32) { 3 }).toCbor()),
    ).encode()

    /** One key of each type, the first with every restriction. */
    private val keys = listOf(
        CoseKey(
            CoseKeyType.OKP, CoseCurve.ED25519, ByteArray(32) { 9 }, kid = byteArrayOf(1), algorithm = -8,
            keyOperations = setOf(2),
        ),
        CwtClaimsSet.decode(p256Claims).confirmationKey!!,
        CoseKey(CoseKeyType.AKP, curve = null, x = ByteArray(KeyType.ML_DSA_44.publicKeyLength), algorithm = -48),
    )

    /** Changed bytes: what still decodes keeps the bytes it came in, which is what both sides of EDHOC hash. */
    @Test
    fun mutatedClaimsSetsFailCleanly() {
        val random = Random(0xC05E1)
        val seeds = listOf(p256Claims, okpClaims, fullClaims)
        seeds.forEach { assertContentEquals(it, CwtClaimsSet.decode(it).encoded) }
        var accepted = 0
        repeat(ITERATIONS) { round ->
            val input = ByteMutator.mutate(seeds[round % seeds.size], random)
            val claims = orNull(input) { CwtClaimsSet.decode(input) } ?: return@repeat
            accepted++
            assertContentEquals(input, claims.encoded)
            claims.confirmationKey?.let(::assertKeyKeepsItsMeaning)
        }
        assertTrue(accepted in ITERATIONS / 100 until ITERATIONS / 2, "both kinds are covered: $accepted accepted")
    }

    /**
     * Changed structure: keys that lose, gain and change parameters, with values of every type and of lengths near the
     * right ones.
     */
    @Test
    fun coseKeysOfAnyShapeFailCleanly() {
        val random = Random(0xC05E2)
        var accepted = 0
        repeat(ITERATIONS) {
            val entries = keys.random(random).toCbor().entries.toMutableList()
            repeat(random.nextInt(0, 4)) {
                when (random.nextInt(3)) {
                    0 -> if (entries.isNotEmpty()) entries.removeAt(random.nextInt(entries.size))
                    1 -> entries.add(random.nextInt(entries.size + 1), label(random) to parameter(random))
                    else -> if (entries.isNotEmpty()) {
                        val index = random.nextInt(entries.size)
                        entries[index] = entries[index].first to parameter(random)
                    }
                }
            }
            val map = CborMap(entries)
            val key = orNull(map.encode()) { CoseKey.fromCbor(map) } ?: return@repeat
            accepted++
            val labels = map.entries.distinctBy { it.first }
            assertEquals(map.entries.size, labels.size, "a repeated label was accepted: $map")
            assertKeyKeepsItsMeaning(key)
        }
        assertTrue(accepted in ITERATIONS / 4 until ITERATIONS * 3 / 4, "both kinds are covered: $accepted accepted")
    }

    /**
     * For each kind of key every single parameter is taken away, repeated and replaced: RFC 9053 §7 names what each
     * needs, and a key whose restriction (`alg`, `key_ops`) kcoap cannot read is refused, not used without it.
     */
    @Test
    fun rfc9053Section7KeysWithOneWrongParameterAreRefused() {
        for (key in keys) {
            val entries = key.toCbor().entries
            for ((index, entry) in entries.withIndex()) {
                val label = (entry.first as CborInt).value.toInt()
                val isOptional = label == CoseKey.LABEL_KID || label == CoseKey.LABEL_KEY_OPS ||
                    (label == CoseKey.LABEL_ALG && key.keyType != CoseKeyType.AKP)
                val without = CborMap(entries - entry)
                val reduced = orNull(without.encode()) { CoseKey.fromCbor(without) }
                assertEquals(isOptional, reduced != null, "$key without $label")

                val twice = CborMap(entries + entry)
                assertEquals(null, orNull(twice.encode()) { CoseKey.fromCbor(twice) }, "$key with $label twice")

                for (wrong in listOf(CborText("2"), CborNull, CborMap())) {
                    val replaced = CborMap(entries.toMutableList().also { it[index] = entry.first to wrong })
                    val decoded = orNull(replaced.encode()) { CoseKey.fromCbor(replaced) }
                    assertEquals(null, decoded, "$key with $label = $wrong")
                }
            }
        }
    }

    /**
     * Changed messages: one that still decodes is encoded to the bytes it came in, and its headers follow the rules.
     */
    @Test
    fun mutatedMessagesFailCleanly() {
        val random = Random(0xC05E3)
        val examples = (SIGN1_EXAMPLES + MAC0_EXAMPLES + ENCRYPT0_EXAMPLES).filter { !it.mustFail }
        val seeds = examples.map { it.message.hexToBytes() }
        var accepted = 0
        repeat(ITERATIONS) { round ->
            val input = ByteMutator.mutate(seeds[round % seeds.size], random)
            for ((read, tag) in listOf(::readSign1 to 0xd2, ::readMac0 to 0xd1, ::readEncrypt0 to 0xd0)) {
                val message = try {
                    orNull(input) { read(input, input.isNotEmpty() && input[0] == tag.toByte()) }
                } catch (e: CoseException) {
                    assertEquals(CoseException.Reason.CRITICAL_HEADER, e.reason)
                    null
                } ?: continue
                accepted++
                // An empty map in the protected bucket is written as an empty string.
                if (!input.toHex().contains("41a0")) assertContentEquals(input, message)
            }
        }
        assertTrue(accepted > ITERATIONS / 100, "$accepted accepted")
    }

    private fun readSign1(bytes: ByteArray, isTagged: Boolean) = CoseSign1.decode(bytes).encode(isTagged)

    private fun readMac0(bytes: ByteArray, isTagged: Boolean) = CoseMac0.decode(bytes).encode(isTagged)

    private fun readEncrypt0(bytes: ByteArray, isTagged: Boolean) = CoseEncrypt0.decode(bytes).encode(isTagged)

    /**
     * Changed tokens: the validator refuses them, without an exception. It may accept a change of what is not
     * authenticated, the tags and the unprotected bucket, and then the claims are the issuer's all the same.
     */
    @Test
    fun mutatedTokensNeverSaySomethingElse() = runTest {
        val random = Random(0xC05E4)
        val crypto = DefaultCryptoBackend()
        val pair = crypto.generateKeyPair(KeyType.ED25519)
        val shared = ByteArray(32) { 5 }
        val validator = TrustedIssuers(
            crypto,
            listOf(
                CwtIssuer("issuer", coseKeyOf(pair, CoseCurve.ED25519, kid = byteArrayOf(1))),
                CwtIssuer.withSharedKey("issuer", shared, MacAlgorithm.HMAC_256_64, keyId = byteArrayOf(2)),
            ),
            audience = "two", subject = ExpectedSubject.NotChecked, clock = clockAt(1_800_000_000),
        )
        val claims = CwtClaimsSet.decode(fullClaims)
        val tokens = listOf(
            Cwt.sign(claims, pair.privateKey, crypto, byteArrayOf(1)).encode(),
            Cwt.mac(claims, shared, MacAlgorithm.HMAC_256_64, crypto, byteArrayOf(2)).encode(),
            Cwt.tagged(Cwt.mac(claims, shared, MacAlgorithm.HMAC_256_64, crypto).encode()),
        )
        for (token in tokens) assertContentEquals(fullClaims, validator.trustedClaims(token).encoded)
        var accepted = 0
        val reasons = HashSet<CwtRefusal>()
        repeat(ITERATIONS) { round ->
            val input = ByteMutator.mutate(tokens[round % tokens.size], random)
            when (val answer = validator.validate(input)) {
                is CwtValidation.Trusted -> {
                    accepted++
                    assertContentEquals(fullClaims, answer.claims.encoded, input.toHex())
                }
                is CwtValidation.Refused -> {
                    reasons += answer.reason
                    assertTrue(answer.detail.length < 400 && answer.detail.all { it in ' '..'~' }, answer.detail)
                }
            }
        }
        assertTrue(accepted < ITERATIONS / 5, "$accepted accepted")
        assertTrue(CwtRefusal.UNREADABLE in reasons && CwtRefusal.SIGNATURE in reasons, "$reasons")
    }

    /** Encoding [key] gives a key that is equal and has the same raw bytes. */
    private fun assertKeyKeepsItsMeaning(key: CoseKey) {
        val again = CoseKey.fromCbor(Cbor.decode(key.encode()) as CborMap)
        assertEquals(key, again)
        assertContentEquals(key.rawPublicKey(), again.rawPublicKey())
        assertEquals(key.permitsVerification, again.permitsVerification)
        assertEquals(key.permitsKeyAgreement, again.permitsKeyAgreement)
    }

    private fun label(random: Random): CborValue =
        if (random.nextInt(10) == 0) CborText("kid") else CborInt(random.nextLong(-3, 5))

    private fun parameter(random: Random): CborValue = when (random.nextInt(8)) {
        0, 1, 2 -> CborInt(random.nextLong(-1, 8))
        3, 4, 5 -> CborBytes(ByteArray(listOf(0, 31, 32, 32, 32, 33, 48, 56, 1312).random(random)) { 9 })
        6 -> CborArray(List(random.nextInt(0, 3)) { CborInt(random.nextLong(1, 10)) })
        else -> listOf(CborBool(true), CborNull, CborInt(Long.MIN_VALUE), CborInt(1L + Int.MAX_VALUE)).random(random)
    }

    private fun <T : Any> orNull(input: ByteArray, decode: () -> T): T? = try {
        decode()
    } catch (_: CborException) {
        null
    } catch (e: Throwable) {
        fail("Unexpected ${e::class.simpleName} for ${input.toHex()}: $e")
    }

    private companion object {
        const val ITERATIONS = 4_000
    }
}
