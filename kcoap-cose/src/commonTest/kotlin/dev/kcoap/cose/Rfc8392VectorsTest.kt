package dev.kcoap.cose

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.asBytes
import dev.kcoap.cbor.asMap
import dev.kcoap.cbor.toCbor
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.cose.vectors.Rfc8392Vectors
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.time.Clock
import kotlin.time.Instant

/** The examples of RFC 8392 Appendix A. What has no random number in it is made again byte for byte. */
class Rfc8392VectorsTest {
    private val crypto = DefaultCryptoBackend()
    private val claims = CwtClaimsSet(
        subject = "erikw",
        issuer = "coap://as.example.com",
        audience = listOf("coap://light.example.com"),
        expirationTime = Instant.fromEpochSeconds(1_444_064_944),
        notBefore = Instant.fromEpochSeconds(1_443_944_944),
        issuedAt = Instant.fromEpochSeconds(1_443_944_944),
        cwtId = byteArrayOf(0x0b, 0x71),
    )
    private val key128 = keyOf(Rfc8392Vectors.KEY_128)
    private val key256 = keyOf(Rfc8392Vectors.KEY_256)
    private val ecdsaKey = keyOf(Rfc8392Vectors.KEY_ECDSA)

    /** The key of the vector without its private part, which [CoseKey] refuses. */
    private val issuerKey = CoseKey.fromCbor(CborMap(ecdsaKey.entries.filter { it.first != (-4).toCbor() }))

    /** The tokens are of October 2015, and valid for 33 hours. */
    private val clock = clockAt(1_444_000_000)

    private fun keyOf(coseKey: String): CborMap = Cbor.decode(coseKey.hexToBytes()).asMap()

    /** `k` of a symmetric key and `d` of a P-256 key: labels -1 and -4 (RFC 9053 §7). */
    private fun CborMap.bytes(label: Int) = get(label)!!.asBytes()

    private fun CborMap.kid() = bytes(CoseKey.LABEL_KID)

    private fun trusting(issuer: CwtIssuer) = TrustedIssuers(
        crypto, listOf(issuer), audience = "coap://light.example.com",
        subject = ExpectedSubject.named("erikw", "coap://as.example.com"), clock,
    )

    @Test
    fun rfc8392AppendixA1ClaimsAreReadAndWritten() {
        val decoded = CwtClaimsSet.decode(Rfc8392Vectors.CLAIMS.hexToBytes())
        assertEquals("erikw", decoded.subject)
        assertEquals("coap://as.example.com", decoded.issuer)
        assertEquals(listOf("coap://light.example.com"), decoded.audience)
        assertEquals(Instant.parse("2015-10-05T17:09:04Z"), decoded.expirationTime)
        assertEquals(Instant.parse("2015-10-04T07:49:04Z"), decoded.notBefore)
        assertEquals(decoded.notBefore, decoded.issuedAt)
        assertEquals("0b71", decoded.cwtId!!.toHex())
        assertNull(decoded.confirmationKey)
        assertEquals(0, decoded.otherClaims.size)
        assertEquals(Rfc8392Vectors.CLAIMS, claims.encoded.toHex())
    }

    @Test
    fun rfc8392AppendixA3TheSignedTokenIsValid() = runTest {
        val token = Rfc8392Vectors.SIGNED.hexToBytes()
        val validator = trusting(CwtIssuer("coap://as.example.com", issuerKey))
        assertEquals(Rfc8392Vectors.CLAIMS, validator.trustedClaims(token).encoded.toHex())

        val pair = crypto.importKeyPair(KeyType.P256, ecdsaKey.bytes(-4), issuerKey.rawPublicKey())
        val again = Cwt.sign(claims, pair.privateKey, crypto, ecdsaKey.kid()).encode()
        val signature = 2 * 64
        assertEquals(Rfc8392Vectors.SIGNED.dropLast(signature), again.toHex().dropLast(signature))
        assertEquals("erikw", validator.trustedClaims(again).subject)
    }

    @Test
    fun rfc8392AppendixA4TheMacedTokenIsValidAndRecreated() = runTest {
        val key = key256.bytes(-1)
        val issuer = CwtIssuer.withSharedKey("coap://as.example.com", key, MacAlgorithm.HMAC_256_64, key256.kid())
        val validator = trusting(issuer)
        val token = Rfc8392Vectors.MACED.hexToBytes()
        assertEquals(Rfc8392Vectors.CLAIMS, validator.trustedClaims(token).encoded.toHex())
        val again = Cwt.mac(claims, key, MacAlgorithm.HMAC_256_64, crypto, key256.kid())
        assertEquals(Rfc8392Vectors.MACED, Cwt.tagged(again.encode()).toHex())
    }

    @Test
    fun rfc8392AppendixA5TheEncryptedTokenIsDecryptedAndRecreated() = runTest {
        val token = Rfc8392Vectors.ENCRYPTED.hexToBytes()
        val message = CoseEncrypt0.decode(token)
        val key = key128.bytes(-1)
        val plaintext = message.decrypt(key, AeadAlgorithm.AES_CCM_16_64_128, crypto)
        assertEquals("erikw", CwtClaimsSet.decode(plaintext).subject)
        val again = CoseEncrypt0.encrypt(claims.encoded, key, AeadAlgorithm.AES_CCM_16_64_128, crypto, message.headers)
        assertEquals(Rfc8392Vectors.ENCRYPTED, again.encode().toHex())

        assertFailsWith<CborException> { Cwt.unverifiedClaims(token) }
        val validator = trusting(CwtIssuer("coap://as.example.com", issuerKey))
        assertEquals(CwtRefusal.UNSUPPORTED, validator.refusal(token).reason)
    }

    @Test
    fun rfc8392AppendixA6TheNestedTokenIsDecryptedValidatedAndRecreated() = runTest {
        val message = CoseEncrypt0.decode(Rfc8392Vectors.NESTED.hexToBytes())
        val key = key128.bytes(-1)
        val inner = message.decrypt(key, AeadAlgorithm.AES_CCM_16_64_128, crypto)
        assertEquals(Rfc8392Vectors.SIGNED, inner.toHex())
        assertEquals("erikw", trusting(CwtIssuer("coap://as.example.com", issuerKey)).trustedClaims(inner).subject)
        val again = CoseEncrypt0.encrypt(inner, key, AeadAlgorithm.AES_CCM_16_64_128, crypto, message.headers)
        assertEquals(Rfc8392Vectors.NESTED, again.encode().toHex())
    }

    /** kcoap reads no floating-point values (ADR 0017), so it refuses this token, whose MAC is right. */
    @Test
    fun rfc8392AppendixA7AFractionalTimeIsRefused() = runTest {
        val token = Rfc8392Vectors.FRACTIONAL.hexToBytes()
        val key = key256.bytes(-1)
        val payload = CoseMac0.decode(token).verify(key, MacAlgorithm.HMAC_256_64, crypto)
        assertEquals("a106fb41d584367c200000", payload.toHex(), "{ 6: 1443944944.5 }")
        assertFailsWith<CborException> { CwtClaimsSet.decode(payload) }
        val issuer = CwtIssuer.withSharedKey(null, key, MacAlgorithm.HMAC_256_64)
        val validator = TrustedIssuers(
            crypto, listOf(issuer), audience = null, ExpectedSubject.NotChecked, clock, allowsNoExpiry = true,
        )
        assertEquals(CwtRefusal.UNREADABLE, validator.refusal(token).reason)
    }
}

/** A clock that stands still. */
internal fun clockAt(epochSeconds: Long): Clock = object : Clock {
    override fun now(): Instant = Instant.fromEpochSeconds(epochSeconds)
}

internal suspend fun CwtValidator.trustedClaims(token: ByteArray): CwtClaimsSet =
    when (val answer = validate(token)) {
        is CwtValidation.Trusted -> answer.claims
        is CwtValidation.Refused -> throw AssertionError(answer.toString())
    }

internal suspend fun CwtValidator.refusal(token: ByteArray): CwtValidation.Refused =
    when (val answer = validate(token)) {
        is CwtValidation.Trusted -> throw AssertionError("$answer")
        is CwtValidation.Refused -> answer
    }
