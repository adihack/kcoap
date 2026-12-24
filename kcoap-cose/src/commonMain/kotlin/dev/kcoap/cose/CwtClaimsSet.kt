package dev.kcoap.cose

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborStrictness
import dev.kcoap.cbor.CborValue
import dev.kcoap.cbor.asLong
import dev.kcoap.cbor.asMap
import dev.kcoap.cbor.asText
import dev.kcoap.cbor.toCbor
import kotlin.time.Instant

/**
 * A CWT Claims Set (RFC 8392) carrying a confirmation key (RFC 8747), the CCS credential type of
 * EDHOC (RFC 9528 §3.5.2): `{ 2: subject, 8: { 1: COSE_Key } }`.
 *
 * EDHOC hashes credentials as received, so [encoded] keeps the exact bytes a credential was parsed
 * from; [toCbor] is only used for credentials created locally, and has their subject and key only.
 *
 * **kcoap does not enforce the claims.** [expirationTime], [notBefore], [issuer] and [audience] are what the claims
 * set says; EDHOC authenticates a peer with an expired one, since kcoap has no wall clock to compare it with. An
 * application that gives its credentials a lifetime checks it, for EDHOC in its credential resolver:
 *
 * ```
 * val resolver = CredentialResolver { id ->
 *     trusted.resolve(id).filter { credential ->
 *         credential.claimsSet?.expirationTime?.let { Clock.System.now() < it } ?: true
 *     }
 * }
 * ```
 */
public class CwtClaimsSet private constructor(
    public val subject: String?,
    public val confirmationKey: CoseKey,
    /** The `iss` claim (RFC 8392 §3.1.1): who issued the claims set. Not enforced. */
    public val issuer: String?,
    /** The `aud` claim (RFC 8392 §3.1.3): whom it is meant for, empty when it does not say. Not enforced. */
    public val audience: List<String>,
    /** The `exp` claim (RFC 8392 §3.1.4): when the claims set stops being acceptable. Not enforced. */
    public val expirationTime: Instant?,
    /** The `nbf` claim (RFC 8392 §3.1.5): from when on it is acceptable. Not enforced. */
    public val notBefore: Instant?,
    /** The `iat` claim (RFC 8392 §3.1.6): when it was issued. */
    public val issuedAt: Instant?,
    private val originalEncoding: ByteArray?,
) {
    public constructor(subject: String?, confirmationKey: CoseKey) :
        this(subject, confirmationKey, null, emptyList(), null, null, null, null)

    public fun toCbor(): CborMap {
        val entries = mutableListOf<Pair<CborValue, CborValue>>()
        subject?.let { entries += CLAIM_SUBJECT.toCbor() to it.toCbor() }
        entries += CLAIM_CNF.toCbor() to CborMap(CNF_COSE_KEY.toCbor() to confirmationKey.toCbor())
        return CborMap(entries)
    }

    /** The bytes this claims set was decoded from, or its own encoding when created locally. */
    public val encoded: ByteArray get() = originalEncoding?.copyOf() ?: toCbor().encode()

    override fun toString(): String = "CwtClaimsSet(subject=$subject, $confirmationKey)"

    public companion object {
        public const val CLAIM_ISSUER: Int = 1
        public const val CLAIM_SUBJECT: Int = 2
        public const val CLAIM_AUDIENCE: Int = 3
        public const val CLAIM_EXPIRATION_TIME: Int = 4
        public const val CLAIM_NOT_BEFORE: Int = 5
        public const val CLAIM_ISSUED_AT: Int = 6
        public const val CLAIM_CNF: Int = 8
        public const val CNF_COSE_KEY: Int = 1
        private const val CNF_ENCRYPTED_COSE_KEY = 2

        /** Far more items than a credential has, and few enough that decoding hostile input costs little. */
        private const val MAX_ITEMS = 1024

        /**
         * Decodes a claims set with a COSE_Key in its `cnf` claim. Claims without a property here are ignored.
         *
         * The encoding must be strict ([CborStrictness.STRICT]): every length in its shortest form, and no map with the
         * same key twice, which RFC 9052 §9 forbids to process. Both sides of EDHOC hash the same bytes, so they must
         * also read the same key in them.
         *
         * @throws CborException for anything else, a claim named here with the wrong type included. Times are whole
         *   seconds: a fraction, which RFC 8392 §2 allows, is a floating-point value and refused as one.
         */
        public fun decode(bytes: ByteArray): CwtClaimsSet {
            val claims = Cbor.decode(bytes, CborStrictness.STRICT, MAX_ITEMS).asMap()
            val cnf = claims[CLAIM_CNF]?.asMap() ?: throw CborException("CWT Claims Set without a cnf claim")
            val key = cnf[CNF_COSE_KEY]?.asMap() ?: throw CborException("cnf claim without a COSE_Key")
            // RFC 8747 §3.1: cnf represents a single key, so at most one of the two forms is present.
            if (cnf[CNF_ENCRYPTED_COSE_KEY] != null) throw CborException("cnf claim with more than one key")
            return CwtClaimsSet(
                subject = claims[CLAIM_SUBJECT]?.asText(),
                confirmationKey = CoseKey.fromCbor(key),
                issuer = claims[CLAIM_ISSUER]?.asText(),
                audience = audienceOf(claims[CLAIM_AUDIENCE]),
                expirationTime = timeOf(claims[CLAIM_EXPIRATION_TIME]),
                notBefore = timeOf(claims[CLAIM_NOT_BEFORE]),
                issuedAt = timeOf(claims[CLAIM_ISSUED_AT]),
                originalEncoding = bytes.copyOf(),
            )
        }

        /**
         * One text string or an array of them (RFC 8392 §3.1.3). An empty array is a claims set for nobody
         * (RFC 7519 §4.1.3) and must not read as one that names no audience.
         */
        private fun audienceOf(value: CborValue?): List<String> = when (value) {
            null -> emptyList()
            is CborArray -> value.items.map(CborValue::asText).ifEmpty { throw CborException("aud claim without an audience") }
            else -> listOf(value.asText())
        }

        /** A NumericDate, seconds since 1970-01-01T00:00:00Z without tag 1 (RFC 8392 §2). */
        private fun timeOf(value: CborValue?): Instant? = value?.let { Instant.fromEpochSeconds(it.asLong()) }
    }
}
