package dev.kcoap.cose

import dev.kcoap.common.KcoapException
import kotlin.coroutines.cancellation.CancellationException

/**
 * Decides whether a CBOR Web Token (RFC 8392) that somebody presents is trusted.
 *
 * [TrustedIssuers] is the implementation kcoap ships. Implement this interface to ask an authorization server, or wrap
 * that class to add a check of your own.
 *
 * Trust has to be said: only [CwtValidation.Trusted], with the claims that were validated, is trust. A check that was
 * forgotten, or whose answer was not looked at, does not compile.
 */
public fun interface CwtValidator {
    /**
     * Whether [token] is trusted. The caller takes the claims from the answer.
     *
     * A valid token is not yet its bearer's: whoever saw it can present it. The caller has the bearer prove that it has
     * the key in the `cnf` claim (RFC 8747), as EDHOC does.
     *
     * An exception means that the check itself failed, for example because a server could not be reached. It is never
     * trust: EDHOC ends the session.
     *
     * @param token a CWT with or without tags, as it was sent. Nothing about it is trusted or bounded.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun validate(token: ByteArray): CwtValidation
}

/** The answer of a [CwtValidator]. */
public sealed class CwtValidation {
    /**
     * The token is trusted.
     *
     * @property claims what its issuer vouches for.
     */
    public class Trusted(public val claims: CwtClaimsSet) : CwtValidation() {
        override fun toString(): String = "Trusted($claims)"
    }

    /**
     * The token is not trusted. The peer is not told why: it would learn what is trusted here.
     *
     * @property reason what is wrong with the token, for an application that counts or reports it.
     * @property detail the same in words, for the log of this side. It is in every line of a log that shows this
     *   answer, so it must not quote text from the token, which could forge such a line.
     */
    public class Refused(public val reason: CwtRefusal, public val detail: String) : CwtValidation() {
        override fun toString(): String = "Refused($reason: $detail)"
    }
}

/** Why a token is not trusted ([CwtValidation.Refused.reason]). More may follow, so keep an `else`. */
public enum class CwtRefusal {
    /**
     * It cannot be read: no CWT, malformed CBOR, a claim of the wrong type, too large, or with something that kcoap's CBOR
     * does not read, such as a time with a fraction ([CwtClaimsSet.decode]).
     */
    UNREADABLE,

    /**
     * It uses something that is not processed here: encryption, a critical header parameter, claims in the header
     * (RFC 9597), or another algorithm than the issuer's key is for.
     */
    UNSUPPORTED,

    /** No trusted issuer has the name in the token, or none of that name has a key that fits it. */
    UNTRUSTED,

    /** The signature or MAC does not verify. */
    SIGNATURE,

    /** It is not valid yet or no longer, or it does not say until when it is. */
    VALIDITY,

    /** It is meant for somebody else, or does not say for whom. */
    AUDIENCE,

    /** It is valid, and not for a subject that is expected; or it was revoked. */
    SUBJECT,

    /** Refused for a reason of the application's own validator. */
    OTHER,
}
