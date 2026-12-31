package dev.kcoap.cose

import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborNull
import dev.kcoap.cbor.CborValue
import dev.kcoap.cbor.CborWriter
import dev.kcoap.cbor.toCbor
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.pq.PostQuantumCryptoBackend
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.days
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/** RFC 8392 §7.2 and the meaning of the claims (RFC 7519 §4.1), as [TrustedIssuers] checks them. */
class TrustedIssuersTest {
    private val crypto = DefaultCryptoBackend()
    private val now = Instant.fromEpochSeconds(NOW)
    private val issuerId = byteArrayOf(1)
    private val claims = CwtClaimsSet(
        subject = "device-17", issuer = "fleet.example", audience = listOf("gateway.example"),
        expirationTime = now + 1.days, issuedAt = now, cwtId = byteArrayOf(17),
    )

    private suspend fun keyPair() = crypto.generateKeyPair(KeyType.ED25519)

    private fun issuer(pair: KeyPair, name: String? = "fleet.example", kid: ByteArray? = null) =
        CwtIssuer(name, coseKeyOf(pair, CoseCurve.ED25519, kid))

    private fun trusting(
        vararg issuers: CwtIssuer,
        audience: String? = "gateway.example",
        subject: ExpectedSubject = ExpectedSubject.NotChecked,
        at: Long = NOW,
        tolerance: Duration = Duration.ZERO,
        allowsNoExpiry: Boolean = false,
        backend: CryptoBackend = crypto,
    ) = TrustedIssuers(backend, issuers.toList(), audience, subject, clockAt(at), tolerance, allowsNoExpiry)

    private suspend fun signed(claims: CwtClaimsSet, pair: KeyPair) = Cwt.sign(claims, pair.privateKey, crypto).encode()

    private suspend fun assertRefused(
        reason: CwtRefusal,
        validator: CwtValidator,
        token: ByteArray,
        name: String = "",
    ) {
        val answer = validator.refusal(token)
        assertEquals(reason, answer.reason, "$name: ${answer.detail}")
    }

    /** All three forms of a token (RFC 8392 §6, §7.1), from an issuer that signs and one that shares a key. */
    @Test
    fun aTokenOfATrustedIssuerIsAccepted() = runTest {
        val pair = keyPair()
        val macKey = ByteArray(32) { it.toByte() }
        val signed = Cwt.sign(claims, pair.privateKey, crypto)
        val maced = Cwt.mac(claims, macKey, MacAlgorithm.HMAC_256_256, crypto)
        val forms = mapOf(
            trusting(issuer(pair)) to
                listOf(signed.encode(), signed.encode(isTagged = false), Cwt.tagged(signed.encode())),
            trusting(CwtIssuer.withSharedKey("fleet.example", macKey, MacAlgorithm.HMAC_256_256)) to
                listOf(maced.encode(), maced.encode(isTagged = false), Cwt.tagged(maced.encode())),
        )
        for ((validator, tokens) in forms) {
            for (token in tokens) {
                assertContentEquals(claims.encoded, validator.trustedClaims(token).encoded)
                assertContentEquals(tokens[1], Cwt.untagged(token))
                assertEquals("device-17", Cwt.unverifiedClaims(token).subject)
            }
        }
    }

    @Test
    fun whatIsNoTokenIsUnreadable() = runTest {
        val pair = keyPair()
        val validator = trusting(issuer(pair))
        val token = signed(claims, pair)
        val untagged = Cwt.untagged(token)
        fun tagged(vararg tags: Long) =
            tags.fold(CborWriter()) { writer, tag -> writer.writeTag(tag) }.toByteArray() + untagged
        val cases = mapOf(
            "nothing" to ByteArray(0),
            "a claims set alone" to claims.encoded,
            "an integer" to byteArrayOf(1),
            "more behind it" to token + 0,
            "tag 61 without the tag of the message" to tagged(61),
            "tag 61 twice" to tagged(61, 61, 18),
            "tag 61 inside" to tagged(18, 61),
            "COSE_Sign, for several signers" to tagged(98),
            "a payload that is no map" to CoseSign1.sign(byteArrayOf(1), pair.privateKey, crypto).encode(),
            "a detached payload" to CoseSign1.sign(claims.encoded, pair.privateKey, crypto, isDetached = true).encode(),
            "a claim of the wrong type" to CoseSign1.sign("a10101".hexToBytes(), pair.privateKey, crypto).encode(),
            "a time with a fraction" to CoseSign1.sign("a104f93e00".hexToBytes(), pair.privateKey, crypto).encode(),
            "a claim twice" to CoseSign1.sign("a2024161024162".hexToBytes(), pair.privateKey, crypto).encode(),
            "too large" to CoseSign1.sign(ByteArray(TrustedIssuers.MAX_TOKEN_SIZE), pair.privateKey, crypto).encode(),
        )
        for ((name, bytes) in cases) assertRefused(CwtRefusal.UNREADABLE, validator, bytes, name)
        for (length in token.indices) {
            assertRefused(CwtRefusal.UNREADABLE, validator, token.copyOf(length), "$length bytes")
        }
        assertFailsWith<CborException> { Cwt.tagged(untagged) }
    }

    /**
     * RFC 8392 §3 has a receiver ignore a claim that it does not understand. kcoap still has to read it, and reads less
     * than CBOR has (ADR 0017), so such a claim refuses the whole token.
     */
    @Test
    fun rfc8392Section3AnUnknownClaimHasToBeReadable() = runTest {
        val pair = keyPair()
        val validator = trusting(issuer(pair))
        // iss, aud and exp, then one more claim.
        fun CborValue.hex() = encode().toHex()
        val known = "01" + "fleet.example".toCbor().hex() + "03" + "gateway.example".toCbor().hex()
        val expiry = (NOW + 60).toCbor().hex()
        suspend fun tokenWith(exp: String, unknown: String) =
            CoseSign1.sign("a4${known}04${exp}1863$unknown".hexToBytes(), pair.privateKey, crypto).encode()
        val unreadable = mapOf(
            "a fraction" to "f93e00",
            "an integer beyond 2^63 - 1" to "1bffffffffffffffff",
            "an array without a length" to "9f01ff",
            "an integer in a longer form" to "1801",
        )
        for ((name, claim) in unreadable) {
            assertRefused(CwtRefusal.UNREADABLE, validator, tokenWith(expiry, claim), name)
        }
        assertRefused(CwtRefusal.UNREADABLE, validator, tokenWith("1bffffffffffffffff", "01"), "exp")
        for (claim in listOf("1b7fffffffffffffff", "c249010000000000000000", "820102", "f5")) {
            assertEquals(1, validator.trustedClaims(tokenWith(expiry, claim)).otherClaims.size, claim)
        }
        validator.trustedClaims(tokenWith("1b7fffffffffffffff", "01"))
    }

    /** The largest token that is read, to the byte. */
    @Test
    fun theSizeOfATokenIsBounded() = runTest {
        val pair = keyPair()
        fun claimsWith(filler: Int) = CwtClaimsSet(
            "s", issuer = "fleet.example", audience = listOf("gateway.example"), expirationTime = now + 1.days,
            otherClaims = CborMap(99.toCbor() to ByteArray(filler).toCbor()),
        )
        val overhead = signed(claimsWith(16_000), pair).size - 16_000
        val largest = signed(claimsWith(TrustedIssuers.MAX_TOKEN_SIZE - overhead), pair)
        assertEquals(TrustedIssuers.MAX_TOKEN_SIZE, largest.size)
        trusting(issuer(pair)).trustedClaims(largest)
        val larger = signed(claimsWith(TrustedIssuers.MAX_TOKEN_SIZE - overhead + 1), pair)
        assertRefused(CwtRefusal.UNREADABLE, trusting(issuer(pair)), larger)
    }

    @Test
    fun whatIsNotProcessedIsUnsupported() = runTest {
        val pair = keyPair()
        val validator = trusting(issuer(pair))
        suspend fun signed(protected: CborMap, unprotected: CborMap = CborMap()) =
            CoseSign1.sign(claims.encoded, pair.privateKey, crypto, CoseHeaders(protected, unprotected)).encode()
        val inHeader = CborMap(CoseHeader.CWT_CLAIMS.toCbor() to CborMap(1.toCbor() to "fleet.example".toCbor()))
        assertRefused(CwtRefusal.UNSUPPORTED, validator, signed(inHeader), "claims in the header")
        assertRefused(CwtRefusal.UNSUPPORTED, validator, signed(CborMap(), inHeader), "claims there, unprotected")
        val critical = CborMap(CoseHeader.CRIT.toCbor() to CborArray(99.toCbor()), 99.toCbor() to 1.toCbor())
        assertRefused(CwtRefusal.UNSUPPORTED, validator, signed(critical), "a critical parameter")
        validator.trustedClaims(signed(CborMap(99.toCbor() to 1.toCbor())))
    }

    /**
     * The issuer's key says how a token is checked. A token that says otherwise is refused, before any cryptography.
     */
    @Test
    fun theTokenDoesNotChooseHowItIsChecked() = runTest {
        val pair = keyPair()
        val key = coseKeyOf(pair, CoseCurve.ED25519)
        val untouched = CountingBackend(crypto)
        val validator = trusting(CwtIssuer("fleet.example", key), backend = untouched)
        // The public key as a MAC key: whoever knows it could make this token.
        val confused = Cwt.mac(claims, key.x, MacAlgorithm.HMAC_256_256, crypto)
        assertRefused(CwtRefusal.UNTRUSTED, validator, confused.encode(), "tagged as MACed")
        assertRefused(CwtRefusal.UNSUPPORTED, validator, confused.encode(isTagged = false), "without a tag")
        fun unsigned(protected: CborMap, unprotected: CborMap) = CborArray(
            (if (protected.size == 0) ByteArray(0) else protected.encode()).toCbor(), unprotected,
            claims.encoded.toCbor(), ByteArray(64).toCbor(),
        ).encode()
        val alg = CoseHeader.ALG.toCbor()
        assertRefused(CwtRefusal.UNSUPPORTED, validator, unsigned(CborMap(), CborMap()), "no algorithm")
        val unprotected = unsigned(CborMap(), CborMap(alg to (-8).toCbor()))
        assertRefused(CwtRefusal.UNSUPPORTED, validator, unprotected, "unprotected")
        assertRefused(CwtRefusal.UNSUPPORTED, validator, unsigned(CborMap(alg to 0.toCbor()), CborMap()), "reserved")
        assertRefused(CwtRefusal.UNSUPPORTED, validator, unsigned(CborMap(alg to "none".toCbor()), CborMap()), "none")
        assertEquals(0, untouched.checks)
        // And a signed token for an issuer with a shared key.
        val sharedKey = CwtIssuer.withSharedKey("fleet.example", key.x, MacAlgorithm.HMAC_256_256)
        val shared = trusting(sharedKey, backend = untouched)
        assertRefused(CwtRefusal.UNTRUSTED, shared, signed(claims, pair))
        val untagged = Cwt.sign(claims, pair.privateKey, crypto).encode(isTagged = false)
        assertRefused(CwtRefusal.UNSUPPORTED, shared, untagged)
        val short = Cwt.mac(claims, key.x, MacAlgorithm.HMAC_256_64, crypto).encode()
        assertRefused(CwtRefusal.UNSUPPORTED, shared, short, "the shorter tag")
    }

    /** An issuer's name belongs to its key: with two of them, neither can speak for the other. */
    @Test
    fun oneIssuerCannotSpeakForAnother() = runTest {
        val fleet = keyPair()
        val guests = keyPair()
        val validator = trusting(issuer(fleet), issuer(guests, "guests.example"))
        fun of(name: String?) = CwtClaimsSet(
            "device-17", issuer = name, audience = listOf("gateway.example"), expirationTime = now + 1.days,
        )
        assertEquals("guests.example", validator.trustedClaims(signed(of("guests.example"), guests)).issuer)
        assertRefused(CwtRefusal.SIGNATURE, validator, signed(of("fleet.example"), guests))
        assertRefused(CwtRefusal.UNTRUSTED, validator, signed(of("Fleet.example"), fleet))
        assertRefused(CwtRefusal.UNTRUSTED, validator, signed(of(null), fleet))
    }

    /**
     * An issuer without a name is one whose tokens have no `iss`. One of them that has a name is not taken for its own.
     */
    @Test
    fun anIssuerWithoutANameGivesNone() = runTest {
        val pair = keyPair()
        val validator = trusting(issuer(pair, name = null))
        val unnamed = CwtClaimsSet("s", audience = listOf("gateway.example"), expirationTime = now + 1.days)
        assertEquals("s", validator.trustedClaims(signed(unnamed, pair)).subject)
        val refusal = validator.refusal(signed(claims, pair))
        assertEquals(CwtRefusal.UNTRUSTED, refusal.reason)
        assertFalse("fleet" in refusal.detail, "names of the token are not repeated: ${refusal.detail}")
    }

    /** RFC 9052 §3.1: `kid` is a hint. It takes keys away, and the signature decides. */
    @Test
    fun anIssuerMayHaveSeveralKeys() = runTest {
        val old = keyPair()
        val new = keyPair()
        val counting = CountingBackend(crypto)
        val validator = trusting(
            issuer(old, kid = byteArrayOf(1)), issuer(new, kid = byteArrayOf(2)), backend = counting,
        )
        suspend fun signedBy(pair: KeyPair, kid: ByteArray?) = Cwt.sign(claims, pair.privateKey, crypto, kid).encode()
        validator.trustedClaims(signedBy(old, issuerId))
        validator.trustedClaims(signedBy(new, byteArrayOf(2)))
        assertEquals(2, counting.checks, "one for each token")
        validator.trustedClaims(signedBy(new, kid = null))
        assertEquals(4, counting.checks, "every key of the issuer")
        assertRefused(CwtRefusal.SIGNATURE, validator, signedBy(new, issuerId), "the wrong key named")
        assertRefused(CwtRefusal.UNTRUSTED, validator, signedBy(new, byteArrayOf(3)), "an unknown key named")
        // Two keys with one ID: both are tried.
        val same = trusting(issuer(old, kid = issuerId), issuer(new, kid = issuerId))
        same.trustedClaims(signedBy(new, issuerId))
        // A key without an ID takes any.
        trusting(issuer(new)).trustedClaims(signedBy(new, byteArrayOf(3)))
        // A key of another type says less about a token than one that could have signed it, whichever is first.
        val other = CwtIssuer("fleet.example", coseKeyOf(crypto.generateKeyPair(KeyType.P256), CoseCurve.P_256))
        for (issuers in listOf(arrayOf(issuer(old), other), arrayOf(other, issuer(old)))) {
            assertRefused(CwtRefusal.SIGNATURE, trusting(*issuers), signedBy(new, kid = null))
        }
    }

    /**
     * An issuer on its way from ES256 to ML-DSA has both keys here. What helps the operator is that the backend lacks
     * ML-DSA, not that the token is under another key than the old one.
     */
    @Test
    fun anAlgorithmThatTheBackendLacksIsNamedWhicheverKeyIsFirst() = runTest {
        val postQuantum = PostQuantumCryptoBackend(crypto)
        val new = postQuantum.generateKeyPair(KeyType.ML_DSA_44)
        val token = Cwt.sign(claims, new.privateKey, postQuantum).encode()
        val algorithm = SignatureAlgorithm.ML_DSA_44.coseId
        val keys = listOf(
            CwtIssuer("fleet.example", coseKeyOf(crypto.generateKeyPair(KeyType.P256), CoseCurve.P_256)),
            CwtIssuer("fleet.example", CoseKey(CoseKeyType.AKP, null, new.publicKey, algorithm = algorithm)),
        )
        for (issuers in listOf(keys, keys.reversed())) {
            val answer = trusting(*issuers.toTypedArray()).validate(token)
            assertIs<CwtValidation.Refused>(answer)
            assertEquals(CwtRefusal.UNSUPPORTED, answer.reason)
            assertTrue("does not have ML_DSA_44" in answer.detail, answer.detail)
            trusting(*issuers.toTypedArray(), backend = postQuantum).trustedClaims(token)
        }
    }

    /** The same for a key that the issuer shares, which stays the caller's to wipe. */
    @Test
    fun aSharedKeyIsCopiedAndMayHaveAnId() = runTest {
        val key = ByteArray(32) { it.toByte() }
        suspend fun tokenOf(kid: ByteArray?) = Cwt.mac(claims, key, MacAlgorithm.HMAC_256_256, crypto, kid).encode()
        val tokens = listOf(tokenOf(issuerId), tokenOf(null))
        val foreign = tokenOf(byteArrayOf(3))
        val given = key.copyOf()
        val id = issuerId.copyOf()
        val validator = trusting(CwtIssuer.withSharedKey("fleet.example", given, MacAlgorithm.HMAC_256_256, id))
        given.fill(0)
        id.fill(0)
        for (token in tokens) validator.trustedClaims(token)
        assertRefused(CwtRefusal.UNTRUSTED, validator, foreign, "an unknown key named")
    }

    /** RFC 7519 §4.1.4 and §4.1.5: valid while exp is after now, from nbf on, to the second. */
    @Test
    fun rfc7519Section4_1TheTimesAreCheckedToTheSecond() = runTest {
        val pair = keyPair()
        val token = Cwt.sign(
            CwtClaimsSet(
                "s", issuer = "fleet.example", audience = listOf("gateway.example"),
                expirationTime = Instant.fromEpochSeconds(NOW + 100), notBefore = Instant.fromEpochSeconds(NOW - 100),
            ),
            pair.privateKey, crypto,
        ).encode()
        for ((tolerance, valid) in mapOf(0.seconds to -100L..99L, 30.seconds to -130L..129L)) {
            for (at in listOf(valid.first, 0, valid.last)) {
                trusting(issuer(pair), at = NOW + at, tolerance = tolerance).trustedClaims(token)
            }
            for (at in listOf(valid.first - 1, valid.last + 1, -NOW)) {
                val refusal = trusting(issuer(pair), at = NOW + at, tolerance = tolerance).refusal(token)
                assertEquals(CwtRefusal.VALIDITY, refusal.reason, "$at with $tolerance")
            }
        }
    }

    /**
     * A device whose clock was never set believes that it is 1970, when nothing has expired. A token with `iat` or
     * `nbf` shows it; one with neither cannot, which the KDoc of `clock` says.
     */
    @Test
    fun aTokenFromTheFutureIsRefused() = runTest {
        val pair = keyPair()
        val token = signed(claims, pair)
        assertRefused(CwtRefusal.VALIDITY, trusting(issuer(pair), at = 0), token)
        assertRefused(CwtRefusal.VALIDITY, trusting(issuer(pair), at = NOW - 1), token)
        trusting(issuer(pair), at = NOW - 1, tolerance = 1.seconds).trustedClaims(token)
        val silent = CwtClaimsSet(
            "s", issuer = "fleet.example", audience = listOf("gateway.example"), expirationTime = now,
        )
        trusting(issuer(pair), at = 0).trustedClaims(signed(silent, pair))
    }

    @Test
    fun aTokenThatNeverExpiresNeedsPermission() = runTest {
        val pair = keyPair()
        val eternal = CwtClaimsSet("s", issuer = "fleet.example", audience = listOf("gateway.example"))
        val token = signed(eternal, pair)
        assertRefused(CwtRefusal.VALIDITY, trusting(issuer(pair)), token)
        trusting(issuer(pair), allowsNoExpiry = true).trustedClaims(token)
        val expired = signed(claims, pair)
        assertRefused(CwtRefusal.VALIDITY, trusting(issuer(pair), at = NOW + 86_400, allowsNoExpiry = true), expired)
    }

    /** The ends of the range of an integer are times like any other, and no sum of them overflows. */
    @Test
    fun extremeTimes() = runTest {
        val pair = keyPair()
        suspend fun signed(expiry: String, start: String) = CoseSign1.sign(
            "a304${expiry}05${start}036161".hexToBytes(), pair.privateKey, crypto,
        ).encode()
        val latest = "1b7fffffffffffffff"
        val earliest = "3b7fffffffffffffff"
        val validator = trusting(issuer(pair, name = null), audience = "a", tolerance = 1000.days)
        validator.trustedClaims(signed(latest, earliest))
        assertRefused(CwtRefusal.VALIDITY, validator, signed(earliest, earliest))
        assertRefused(CwtRefusal.VALIDITY, validator, signed(latest, latest))
    }

    /** RFC 7519 §4.1.3: a token for somebody else must be rejected. One for nobody in particular could go anywhere. */
    @Test
    fun rfc7519Section4_1_3TheAudienceHasToBeThisSide() = runTest {
        val pair = keyPair()
        suspend fun tokenFor(vararg audience: String) = Cwt.sign(
            CwtClaimsSet("s", issuer = "fleet.example", audience = audience.toList(), expirationTime = now + 1.days),
            pair.privateKey, crypto,
        ).encode()
        val named = trusting(issuer(pair))
        named.trustedClaims(tokenFor("gateway.example"))
        named.trustedClaims(tokenFor("other.example", "gateway.example"))
        assertRefused(CwtRefusal.AUDIENCE, named, tokenFor("other.example"))
        assertRefused(CwtRefusal.AUDIENCE, named, tokenFor("GATEWAY.example"))
        assertRefused(CwtRefusal.AUDIENCE, named, tokenFor())
        val unnamed = trusting(issuer(pair), audience = null)
        unnamed.trustedClaims(tokenFor())
        assertRefused(CwtRefusal.AUDIENCE, unnamed, tokenFor("gateway.example"))
    }

    @Test
    fun theSubjectHasToBeExpected() = runTest {
        val pair = keyPair()
        val guests = keyPair()
        val issuers = arrayOf(issuer(pair), issuer(guests, "guests.example"))
        val token = signed(claims, pair)
        trusting(issuer(pair), subject = ExpectedSubject.named("device-17")).trustedClaims(token)
        val refusal = trusting(issuer(pair), subject = ExpectedSubject.named("gateway")).refusal(token)
        assertEquals("Refused(SUBJECT: The token is not about the expected subject: gateway)", refusal.toString())

        // The same subject, from an issuer that is trusted for something else.
        val other = CwtClaimsSet(
            "device-17", issuer = "guests.example", audience = listOf("gateway.example"), expirationTime = now + 1.days,
        )
        val foreign = signed(other, guests)
        val failure = assertFailsWith<IllegalArgumentException> {
            trusting(*issuers, subject = ExpectedSubject.named("device-17"))
        }
        assertTrue("device-17" in failure.message!!, failure.message)
        trusting(issuer(pair), issuer(guests), subject = ExpectedSubject.named("device-17")).trustedClaims(token)
        val ofFleet = trusting(*issuers, subject = ExpectedSubject.named("device-17", issuer = "fleet.example"))
        ofFleet.trustedClaims(token)
        assertRefused(CwtRefusal.SUBJECT, ofFleet, foreign)
        assertFailsWith<IllegalArgumentException> { ExpectedSubject.named("") }
    }

    /**
     * A lambda decides on verified claims only, also on whether a token was revoked. Its own failure is not a refusal.
     */
    @Test
    fun theApplicationIsAskedLast() = runTest {
        val pair = keyPair()
        var asked = 0
        val revoked = listOf(byteArrayOf(17))
        val subject = ExpectedSubject { presented ->
            asked++
            presented.subject != null && revoked.none { presented.hasCwtId(it) }
        }
        val validator = trusting(issuer(pair), subject = subject)
        val token = signed(claims, pair)
        assertRefused(CwtRefusal.SUBJECT, validator, token)
        assertEquals(1, asked)
        val forged = token.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        assertRefused(CwtRefusal.SIGNATURE, validator, forged)
        assertRefused(CwtRefusal.VALIDITY, trusting(issuer(pair), subject = subject, at = NOW + 86_400), token)
        assertRefused(CwtRefusal.AUDIENCE, trusting(issuer(pair), subject = subject, audience = "x"), token)
        assertEquals(1, asked, "never for a token that is not valid")
        val unreachable = trusting(issuer(pair), subject = { throw IllegalStateException("database") })
        assertFailsWith<IllegalStateException> { unreachable.validate(token) }
    }

    /** The example in the KDoc of [ExpectedSubject]: a token without an ID could not be revoked by one. */
    @Test
    fun aTokenThatCouldNotBeRevokedIsRefused() = runTest {
        val pair = keyPair()
        val inventory = setOf("device-17")
        val revokedIds = listOf(byteArrayOf(1))
        val devices = ExpectedSubject { claims ->
            claims.subject in inventory && claims.cwtId != null && revokedIds.none { claims.hasCwtId(it) }
        }
        val validator = trusting(issuer(pair), subject = devices)
        validator.trustedClaims(signed(claims, pair))
        for (id in listOf(null, byteArrayOf(1))) {
            val token = CwtClaimsSet(
                "device-17", issuer = "fleet.example", audience = listOf("gateway.example"),
                expirationTime = now + 1.days, cwtId = id,
            )
            assertRefused(CwtRefusal.SUBJECT, validator, signed(token, pair), "the ID is ${id?.size} bytes long")
        }
    }

    /**
     * A backend that fails says nothing about the token, so the failure is not turned into a refusal, nor into trust.
     */
    @Test
    fun aFailureOfTheBackendIsPassedOn() = runTest {
        val pair = keyPair()
        val token = signed(claims, pair)
        val broken = CountingBackend(crypto) { throw IllegalStateException("the card was pulled") }
        val failure = assertFailsWith<CoseException> { trusting(issuer(pair), backend = broken).validate(token) }
        assertEquals(CoseException.Reason.BACKEND, failure.reason)
    }

    @Test
    fun aConfigurationThatCannotWorkIsRefusedAtOnce() = runTest {
        val pair = keyPair()
        assertFailsWith<IllegalArgumentException> { trusting() }
        for (tolerance in listOf((-1).seconds, Duration.INFINITE)) {
            assertFailsWith<IllegalArgumentException> { trusting(issuer(pair), tolerance = tolerance) }
        }
        val agreement = crypto.generateKeyPair(KeyType.X25519)
        assertFailsWith<IllegalArgumentException> { CwtIssuer("x", coseKeyOf(agreement, CoseCurve.X25519)) }
        val notForVerifying = CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, pair.publicKey, keyOperations = setOf(1))
        assertFailsWith<IllegalArgumentException> { CwtIssuer("x", notForVerifying) }
        assertFailsWith<IllegalArgumentException> {
            CwtIssuer.withSharedKey("x", ByteArray(8), MacAlgorithm.HMAC_256_64)
        }
        val shared = CwtIssuer.withSharedKey("x", ByteArray(32) { 0x55 }, MacAlgorithm.HMAC_256_64)
        assertEquals("CwtIssuer(x, a shared key for HMAC_256_64)", shared.toString())
        assertTrue("55" !in trusting(shared).toString())
    }

    /** Claims that say who issued it, and nothing else. */
    @Test
    fun aTokenWithoutClaimsIsNotTrusted() = runTest {
        val pair = keyPair()
        val empty = CoseSign1.sign(CborMap().encode(), pair.privateKey, crypto).encode()
        val validator = trusting(issuer(pair, name = null), audience = null)
        assertRefused(CwtRefusal.VALIDITY, validator, empty)
        val nothing = CborArray(ByteArray(0).toCbor(), CborMap(), CborNull, ByteArray(0).toCbor()).encode()
        assertRefused(CwtRefusal.UNREADABLE, validator, nothing)
    }

    /** Counts the signatures that are checked, and can fail instead. */
    private class CountingBackend(
        private val inner: CryptoBackend,
        private val fail: (() -> Nothing)? = null,
    ) : CryptoBackend by inner {
        var checks = 0
            private set

        override suspend fun verify(
            algorithm: SignatureAlgorithm,
            publicKey: ByteArray,
            data: ByteArray,
            signature: ByteArray,
        ): Boolean {
            checks++
            fail?.invoke()
            return inner.verify(algorithm, publicKey, data, signature)
        }
    }

    private companion object {
        const val NOW = 1_800_000_000L
    }
}
