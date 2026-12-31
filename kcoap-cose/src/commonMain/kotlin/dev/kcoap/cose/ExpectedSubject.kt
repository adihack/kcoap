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
 *     claims.subject in inventory && revokedIds.none { claims.hasCwtId(it) }
 * }
 * ```
 *
 * **This is also the place to refuse a revoked token**, since a token stays valid until it expires. Go by the subject
 * or by the `cti` claim ([CwtClaimsSet.hasCwtId]), and refuse a token without the one you go by: a lambda such as
 * `claims.subject !in revoked` accepts one that names nobody. Do not go by a hash of the token. Whoever has it can add
 * an unprotected header parameter, or turn an ECDSA signature into its twin, and has another token that verifies.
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
         *   name it when [TrustedIssuers] has several. With null, any of them may issue a token for [subject].
         * @throws IllegalArgumentException when [subject] is empty.
         */
        public fun named(subject: String, issuer: String? = null): ExpectedSubject {
            require(subject.isNotEmpty()) { "An empty subject identifies nobody" }
            return NamedSubject(subject + issuer?.let { " of $it" }.orEmpty()) { claims ->
                claims.subject == subject && (issuer == null || claims.issuer == issuer)
            }
        }

        /**
         * Accepts every subject the issuers vouch for, whoever it is. Right only when that is the whole policy, or when
         * the application looks at the claims afterwards, before it acts on what the peer sends.
         */
        public val NotChecked: ExpectedSubject = NamedSubject("anybody") { true }
    }
}

/** An expectation that can say in a message whom it expects. */
internal class NamedSubject(
    private val description: String,
    private val predicate: (CwtClaimsSet) -> Boolean,
) : ExpectedSubject {
    override suspend fun matches(claims: CwtClaimsSet): Boolean = predicate(claims)

    override fun toString(): String = description
}
