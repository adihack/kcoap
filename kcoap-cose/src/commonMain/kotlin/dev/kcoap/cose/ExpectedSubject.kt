package dev.kcoap.cose

/**
 * Whom a token must be about. [TrustedIssuers] needs one, because a valid token alone says no more than that a trusted
 * issuer made it, for somebody: without this check every device with a token of the same issuer can pose as any other.
 *
 * - One known peer, as a device knows its gateway: [named].
 * - One of a set, such as the devices a server knows: a lambda that decides on the claims.
 * - Whoever has a token of the issuers: [NotChecked], which says so where it is used.
 *
 * ```
 * val gateway = ExpectedSubject.named("gateway.example", issuer = "fleet.example")
 * val devices = ExpectedSubject { claims ->
 *     claims.subject in inventory && claims.cwtId != null && revokedIds.none { claims.hasCwtId(it) }
 * }
 * ```
 *
 * **This is also the place to refuse a revoked token**, since a token stays valid until it expires. Go by the subject
 * or by the `cti` claim ([CwtClaimsSet.hasCwtId]), which the issuer has to write then, and refuse a token without the
 * one you go by: a lambda such as `claims.subject !in revoked` accepts one that names nobody. Do not go by a hash of
 * the token. Whoever has it can add an unprotected header parameter, or turn an ECDSA signature into its twin, and has
 * another token that verifies.
 *
 * **A node that is client and server leaves out its own name.** Where its peer may be any device of a fleet and it is
 * one of them, somebody on the way can send its messages back to it, and it takes itself for the peer (RFC 9528 §9.2).
 * kcoap-edhoc notices that by the key, so not when the node has one for each role.
 */
public fun interface ExpectedSubject {
    /**
     * Whether [claims] are those of an expected peer. It is asked last, when signature, times and audience are known to
     * be right, so everything in the claims is what their issuer vouches for.
     */
    public suspend fun matches(claims: CwtClaimsSet): Boolean

    public companion object {
        /**
         * The token is about [subject], character for character (RFC 8392 §3.1.2).
         *
         * @param issuer who has to say so. A subject is unique only among those of one issuer (RFC 7519 §4.1.2), so
         *   [TrustedIssuers] wants it when its issuers have different names. Null is for the only one there is.
         * @throws IllegalArgumentException when [subject] is empty.
         */
        public fun named(subject: String, issuer: String? = null): ExpectedSubject {
            require(subject.isNotEmpty()) { "An empty subject identifies nobody" }
            return NamedSubject(subject, issuer)
        }

        /**
         * Accepts every subject the issuers vouch for, whoever it is, this side included. Right only when that is the
         * whole policy, or when the application looks at the claims afterwards, before it acts on what the peer sends.
         */
        public val NotChecked: ExpectedSubject = AnySubject
    }
}

/** What [ExpectedSubject.named] makes. */
internal class NamedSubject(private val subject: String, val issuer: String?) : ExpectedSubject {
    override suspend fun matches(claims: CwtClaimsSet): Boolean =
        claims.subject == subject && (issuer == null || claims.issuer == issuer)

    override fun toString(): String = subject + issuer?.let { " of $it" }.orEmpty()
}

private object AnySubject : ExpectedSubject {
    override suspend fun matches(claims: CwtClaimsSet): Boolean = true

    override fun toString(): String = "anybody"
}
