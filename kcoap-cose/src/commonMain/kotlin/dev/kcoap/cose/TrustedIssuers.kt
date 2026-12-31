package dev.kcoap.cose

import dev.kcoap.cbor.CborException
import dev.kcoap.cose.CoseException.Reason
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.UnsupportedAlgorithmException
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Instant

/**
 * Validates signed and MACed CWTs (RFC 8392 §7.2) by the keys of the issuers it is given.
 *
 * ```
 * val validator = TrustedIssuers(
 *     crypto,
 *     issuers = listOf(CwtIssuer("fleet.example", issuerPublicKey)),
 *     audience = "gateway.example",
 *     subject = ExpectedSubject { claims -> claims.subject in inventory },
 * )
 * ```
 *
 * A token is accepted when all of this holds:
 *
 * - One of the [issuers] has the name in the token's `iss` claim, and its signature or MAC verifies with that issuer's
 *   key. The key decides on the kind of message and on the algorithm, never the token.
 * - It is for the [audience].
 * - The clock is before `exp`, and not before `nbf` and `iat`. A token must have an `exp`, unless [allowsNoExpiry].
 * - Its claims are those of the expected [subject], which is asked last.
 *
 * What it does not know, it refuses: encrypted tokens (decrypt them first and validate what is inside), critical header
 * parameters, and claims in the header (RFC 9597), which would have to be compared with those in the token. Claims that
 * it does not know are in [CwtClaimsSet.otherClaims] and refuse nothing, if kcoap's CBOR can read them. A token with a
 * floating-point value anywhere is refused, a time with a fraction among them, and so is one with an integer beyond
 * 2^63 - 1 or without the shortest encoding, as [CwtClaimsSet.decode] says: have the issuer write whole seconds.
 *
 * **It checks once.** In EDHOC that is at the handshake: the OSCORE context that comes out of it does not end with the
 * token by itself. kcoap-edhoc-oscore's `ExpiringContexts` sees to that.
 *
 * **It does not know about revocation**: a token stays valid until it expires. Issue short-lived ones, or refuse those
 * you know to be revoked in [subject]; [ExpectedSubject] says how.
 *
 * The token comes from a peer that is not authenticated yet, so its cost is bounded: by [MAX_TOKEN_SIZE] and the number
 * of its CBOR items before it is read, and by one signature check for each key of the issuer it names.
 *
 * An instance has no state and may be shared.
 *
 * @property issuers whose word is taken, with their keys.
 * @property audience the name of this side in the tokens' `aud` claim, compared character for character. A token
 *   without the claim is refused: RFC 8747 §4 recommends it, since the receiver of a token could otherwise present it
 *   elsewhere. Null when tokens name no audience; one that does is refused then (RFC 7519 §4.1.3).
 * @property subject whom the token must be about.
 * @param clock what the times of a token are compared with. **A device whose clock was never set** believes that it is
 *   1970, and every token has yet to expire then. The `iat` or `nbf` claim of a token shows that something is wrong,
 *   and it is refused; one that has neither cannot, so have the issuer write `iat`.
 * @param clockTolerance how far the clocks of this side and of the issuer may be apart. It lengthens the life of a
 *   token by as much at both ends.
 * @param allowsNoExpiry whether a token without an `exp` claim is accepted, which then is valid as long as the issuer's
 *   key is in [issuers].
 * @throws IllegalArgumentException when there is no issuer, or [clockTolerance] is negative or infinite; or when the
 *   issuers have different names and [subject] is an [ExpectedSubject.named] that says none of them: each could name a
 *   device of its own like that.
 */
public class TrustedIssuers(
    private val crypto: CryptoBackend,
    issuers: List<CwtIssuer>,
    public val audience: String?,
    public val subject: ExpectedSubject,
    private val clock: Clock = Clock.System,
    private val clockTolerance: Duration = Duration.ZERO,
    private val allowsNoExpiry: Boolean = false,
) : CwtValidator {
    public val issuers: List<CwtIssuer> = issuers.toList()

    init {
        require(this.issuers.isNotEmpty()) { "Without an issuer no token is trusted" }
        require(!clockTolerance.isNegative() && clockTolerance.isFinite()) {
            "clockTolerance must be neither negative nor infinite"
        }
        val hasOneName = this.issuers.distinctBy { it.name }.size == 1
        require(hasOneName || subject !is NamedSubject || subject.issuer != null) {
            "Each of these issuers could name a device \"$subject\": say whose it is"
        }
    }

    override suspend fun validate(token: ByteArray): CwtValidation = try {
        CwtValidation.Trusted(trustedClaimsOf(token))
    } catch (e: Refusal) {
        e.answer
    }

    /** The claims of [token] once every check has passed; the first that does not throws its [Refusal]. */
    private suspend fun trustedClaimsOf(token: ByteArray): CwtClaimsSet {
        if (token.size > MAX_TOKEN_SIZE) refuse(CwtRefusal.UNREADABLE, "A token of more than $MAX_TOKEN_SIZE bytes")
        val claims = verifiedClaimsOf(token)
        checkTimes(claims, clock.now())
        checkAudience(claims)
        if (!subject.matches(claims)) {
            val expected = (subject as? NamedSubject)?.let { ": $it" }.orEmpty()
            refuse(CwtRefusal.SUBJECT, "The token is not about the expected subject$expected")
        }
        return claims
    }

    /** RFC 8392 §7.2 steps 1 to 7: the claims, with the signature or MAC verified. */
    private suspend fun verifiedClaimsOf(token: ByteArray): CwtClaimsSet {
        val envelope: Cwt.Envelope
        val headers: CoseHeaders
        val issuer: String?
        try {
            envelope = Cwt.envelopeOf(token)
            if (envelope.messageTag == CoseEncrypt0.TAG) {
                refuse(CwtRefusal.UNSUPPORTED, "The token is encrypted, and has to be decrypted first")
            }
            val message = envelope.decode()
            headers = message.headers
            issuer = Cwt.unverifiedClaimsOf(message).issuer
        } catch (e: CborException) {
            refuse(CwtRefusal.UNREADABLE, "The token cannot be read: ${e.message}")
        }
        // RFC 9597 §2: claims in both places must have the same values, which nobody here compares.
        if (headers[CoseHeader.CWT_CLAIMS] != null) {
            refuse(CwtRefusal.UNSUPPORTED, "The token has claims in its header (RFC 9597)")
        }
        // Everything read so far serves to find the key. What is returned comes from verify().
        val candidates = candidatesFor(issuer, envelope.messageTag, headers.kid)
        return CwtClaimsSet.decode(verifiedPayloadOf(envelope.message, candidates))
    }

    /** The keys that a token of the issuer [name] can be under. The hints it gives take keys away and never add one. */
    private fun candidatesFor(name: String?, messageTag: Long?, kid: ByteArray?): List<CwtIssuer> {
        val named = issuers.filter { it.name == name }
        if (named.isEmpty()) {
            val claimed = if (name == null) "no issuer" else "an issuer that is not trusted here"
            refuse(CwtRefusal.UNTRUSTED, "The token names $claimed")
        }
        return named.filter { issuer ->
            val expected = issuer.key.kid
            (messageTag == null || messageTag == issuer.key.messageTag) &&
                (kid == null || expected == null || kid.contentEquals(expected))
        }.ifEmpty {
            refuse(CwtRefusal.UNTRUSTED, "No key of the issuer $name fits the token's kid and kind of message")
        }
    }

    /** The payload of [message], verified with one of the [candidates], of which one has to do. */
    private suspend fun verifiedPayloadOf(message: ByteArray, candidates: List<CwtIssuer>): ByteArray {
        var failure: CoseException? = null
        for (issuer in candidates) {
            try {
                return issuer.key.verify(message, crypto)
            } catch (e: CoseException) {
                // A failure of the backend is not one of the token, and passes to the caller.
                if (e.reason == Reason.BACKEND) throw e
                // Of several, that the token is for another key says least: it holds for all but the one it is under.
                if (failure == null || failure.isOfAnotherAlgorithm || e.reason == Reason.AUTHENTICATION) failure = e
            }
        }
        val reason = when (checkNotNull(failure).reason) {
            Reason.ALGORITHM, Reason.CRITICAL_HEADER -> CwtRefusal.UNSUPPORTED
            else -> CwtRefusal.SIGNATURE
        }
        refuse(reason, "The token is not the issuer's: ${failure.message}")
    }

    /** Whether the token is for another algorithm than the key's, and not for one that the backend lacks. */
    private val CoseException.isOfAnotherAlgorithm: Boolean
        get() = reason == Reason.ALGORITHM && cause !is UnsupportedAlgorithmException

    /** RFC 7519 §4.1.4 to §4.1.6, which RFC 8392 §3.1 takes over. */
    private fun checkTimes(claims: CwtClaimsSet, now: Instant) {
        val expirationTime = claims.expirationTime
        if (expirationTime == null) {
            if (!allowsNoExpiry) refuse(CwtRefusal.VALIDITY, "The token does not say when it expires")
        } else if (now >= expirationTime + clockTolerance) {
            refuse(CwtRefusal.VALIDITY, "The token expired at $expirationTime, and it is $now")
        }
        for ((name, start) in listOf("nbf" to claims.notBefore, "iat" to claims.issuedAt)) {
            if (start != null && now + clockTolerance < start) {
                refuse(CwtRefusal.VALIDITY, "The token is not valid before $start ($name), and it is $now")
            }
        }
    }

    private fun checkAudience(claims: CwtClaimsSet) {
        when {
            audience == null -> if (claims.audience.isNotEmpty()) {
                refuse(CwtRefusal.AUDIENCE, "The token names an audience, and this side has no name")
            }
            claims.audience.isEmpty() -> refuse(CwtRefusal.AUDIENCE, "The token does not say for whom it is")
            audience !in claims.audience -> refuse(CwtRefusal.AUDIENCE, "The token is not for $audience")
        }
    }

    private fun refuse(reason: CwtRefusal, detail: String): Nothing =
        throw Refusal(CwtValidation.Refused(reason, detail))

    /**
     * How a check says no. An exception inside this class, because a check that returned its answer could have it
     * overlooked; [validate] makes the answer of it.
     */
    private class Refusal(val answer: CwtValidation.Refused) : Exception(answer.detail)

    override fun toString(): String = "TrustedIssuers($issuers, audience=$audience, subject=$subject)"

    public companion object {
        /** The largest token that is read, in bytes: room for an ML-DSA-87 key and signature, 7.2 kB, and much else. */
        public const val MAX_TOKEN_SIZE: Int = 16_384
    }
}
