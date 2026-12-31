package dev.kcoap.cose

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.CborArray
import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborInt
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborStrictness
import dev.kcoap.cbor.CborText
import dev.kcoap.cbor.CborValue
import dev.kcoap.cbor.asBytes
import dev.kcoap.cbor.asLong
import dev.kcoap.cbor.asMap
import dev.kcoap.cbor.asText
import dev.kcoap.cbor.toCbor
import dev.kcoap.common.KcoapException
import dev.kcoap.common.toHex
import kotlin.time.Instant

/**
 * A CWT Claims Set (RFC 8392): what somebody says about a subject, such as its name and, in the `cnf` claim (RFC 8747),
 * the key that proves to be it.
 *
 * It is the content of a CBOR Web Token ([Cwt]), where an issuer vouches for it, and on its own the CCS credential of
 * EDHOC (RFC 9528 §3.5.2), where nobody does: `{ 2: subject, 8: { 1: COSE_Key } }`.
 *
 * ```
 * val claims = CwtClaimsSet(
 *     subject = "device-17", confirmationKey = devicePublicKey, issuer = "fleet.example",
 *     audience = listOf("gateway.example"), issuedAt = now, expirationTime = now + 30.days,
 * )
 * ```
 *
 * EDHOC hashes credentials as received, so [encoded] keeps the exact bytes that a claims set was decoded from.
 *
 * **This class does not enforce the claims.** [expirationTime], [notBefore], [issuer] and [audience] are what the
 * claims set says. For a token, [TrustedIssuers] checks them together with the signature. For a CCS nobody does: EDHOC
 * authenticates a peer with an expired one. An application that gives its CCS credentials a lifetime checks it in its
 * credential resolver:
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
    /** The `sub` claim (RFC 8392 §3.1.2): whom the claims are about. It is unique only among those of one issuer. */
    public val subject: String?,
    /**
     * The COSE_Key of the `cnf` claim (RFC 8747 §3.2): the public key whose private key the subject has. Null when
     * there is none, which EDHOC takes for no credential.
     */
    public val confirmationKey: CoseKey?,
    /** The `iss` claim (RFC 8392 §3.1.1): who issued the claims set. */
    public val issuer: String?,
    /** The `aud` claim (RFC 8392 §3.1.3): whom it is meant for, empty when it does not say. */
    public val audience: List<String>,
    /** The `exp` claim (RFC 8392 §3.1.4): from when on the claims set must not be accepted. */
    public val expirationTime: Instant?,
    /** The `nbf` claim (RFC 8392 §3.1.5): from when on it is acceptable. */
    public val notBefore: Instant?,
    /** The `iat` claim (RFC 8392 §3.1.6): when it was issued. */
    public val issuedAt: Instant?,
    cwtId: ByteArray?,
    confirmationKeyId: ByteArray?,
    /**
     * The claims without a property here, by their labels (RFC 8392 §3 says to ignore what is not understood). A `cnf`
     * claim (8) is among them when it has neither a COSE_Key nor a key ID: the claims set is then bound to a key in a
     * way that kcoap does not read.
     */
    public val otherClaims: CborMap,
    private val originalEncoding: ByteArray?,
) {
    private val cwtIdBytes = cwtId?.copyOf()
    private val confirmationKeyIdBytes = confirmationKeyId?.copyOf()

    /**
     * The `cti` claim (RFC 8392 §3.1.7): a number that names this one token. To look for it in a list, use [hasCwtId].
     */
    public val cwtId: ByteArray? get() = cwtIdBytes?.copyOf()

    /**
     * The key ID of the `cnf` claim (RFC 8747 §3.4), for a receiver that has the key already. Key IDs are not unique,
     * and only the issuer knows which key it meant. When there is a [confirmationKey] as well, that one counts.
     */
    public val confirmationKeyId: ByteArray? get() = confirmationKeyIdBytes?.copyOf()

    /**
     * Claims to be made into a CWT or a CCS.
     *
     * Times are cut to whole seconds, which is what the encoding has (ADR 0017), so this object says what its bytes
     * say.
     *
     * @param otherClaims further claims, by an integer or text as their label. A `cnf` claim may be among them only to
     *   name a key in a way that has no parameter here.
     * @throws IllegalArgumentException when [otherClaims] has a label twice, of another type, or one that is a
     *   parameter here; or a `cnf` that is no map, or that has a COSE_Key or a key ID.
     */
    public constructor(
        subject: String?,
        confirmationKey: CoseKey? = null,
        issuer: String? = null,
        audience: List<String> = emptyList(),
        expirationTime: Instant? = null,
        notBefore: Instant? = null,
        issuedAt: Instant? = null,
        cwtId: ByteArray? = null,
        confirmationKeyId: ByteArray? = null,
        otherClaims: CborMap = CborMap(),
    ) : this(
        subject, confirmationKey, issuer, audience.toList(),
        expirationTime?.wholeSeconds(), notBefore?.wholeSeconds(), issuedAt?.wholeSeconds(),
        cwtId, confirmationKeyId, CborMap(otherClaims.entries.toList()), originalEncoding = null,
    ) {
        val labels = this.otherClaims.entries.map { it.first }
        require(labels.all(::isClaimKey)) { "A claim's label is an integer or a text" }
        require(labels.toSet().size == labels.size) { "otherClaims has a claim twice" }
        val hasConfirmation = confirmationKey != null || confirmationKeyId != null
        require(labels.none { it in OWN_CLAIMS || (it == CNF && hasConfirmation) }) {
            "otherClaims has a claim that is a parameter of its own"
        }
        // What decode() leaves there, so that the object and its bytes say the same.
        val otherConfirmation = this.otherClaims[CNF]
        require(otherConfirmation == null || (otherConfirmation is CborMap && !isReadable(otherConfirmation))) {
            "The cnf in otherClaims is no map, or has a COSE_Key or a key ID, which are parameters of their own"
        }
    }

    /** The claims as a map: those with a property by their labels, then [otherClaims]. */
    public fun toCbor(): CborMap {
        val entries = mutableListOf<Pair<CborValue, CborValue>>()
        issuer?.let { entries += CLAIM_ISSUER.toCbor() to it.toCbor() }
        subject?.let { entries += CLAIM_SUBJECT.toCbor() to it.toCbor() }
        if (audience.isNotEmpty()) {
            entries += CLAIM_AUDIENCE.toCbor() to
                (audience.singleOrNull()?.toCbor() ?: CborArray(audience.map(String::toCbor)))
        }
        expirationTime?.let { entries += CLAIM_EXPIRATION_TIME.toCbor() to it.epochSeconds.toCbor() }
        notBefore?.let { entries += CLAIM_NOT_BEFORE.toCbor() to it.epochSeconds.toCbor() }
        issuedAt?.let { entries += CLAIM_ISSUED_AT.toCbor() to it.epochSeconds.toCbor() }
        cwtIdBytes?.let { entries += CLAIM_CWT_ID.toCbor() to it.toCbor() }
        val confirmation = listOfNotNull(
            confirmationKey?.let { CNF_COSE_KEY.toCbor() to it.toCbor() },
            confirmationKeyIdBytes?.let { CNF_KEY_ID.toCbor() to it.toCbor() },
        )
        if (confirmation.isNotEmpty()) entries += CNF to CborMap(confirmation)
        return CborMap(entries + otherClaims.entries)
    }

    /** The bytes this claims set was decoded from, or its own encoding when created locally. */
    public val encoded: ByteArray get() = originalEncoding?.copyOf() ?: toCbor().encode()

    /**
     * Whether the `cti` claim is [id]. For refusing tokens that are known to be revoked: two arrays with the same bytes
     * are not equal in Kotlin, so `cwtId in revokedIds` would go on trusting them.
     */
    public fun hasCwtId(id: ByteArray): Boolean = cwtIdBytes?.contentEquals(id) == true

    override fun toString(): String = buildList {
        issuer?.let { add("issuer=${printable(it)}") }
        add("subject=${subject?.let(::printable)}")
        cwtIdBytes?.let { add("cti=${it.copyOf(minOf(it.size, PRINTED_LENGTH / 2)).toHex()}") }
        confirmationKey?.let { add("$it") }
    }.joinToString(prefix = "CwtClaimsSet(", postfix = ")")

    /** [text] for a line of a log, short and without what could end the line: a peer may have chosen it. */
    private fun printable(text: String): String =
        text.take(PRINTED_LENGTH).map { if (it in ' '..'~') it else '?' }.joinToString("")

    public companion object {
        public const val CLAIM_ISSUER: Int = 1
        public const val CLAIM_SUBJECT: Int = 2
        public const val CLAIM_AUDIENCE: Int = 3
        public const val CLAIM_EXPIRATION_TIME: Int = 4
        public const val CLAIM_NOT_BEFORE: Int = 5
        public const val CLAIM_ISSUED_AT: Int = 6
        public const val CLAIM_CWT_ID: Int = 7
        public const val CLAIM_CNF: Int = 8
        public const val CNF_COSE_KEY: Int = 1
        private const val CNF_ENCRYPTED_COSE_KEY = 2
        public const val CNF_KEY_ID: Int = 3

        private val CNF = CLAIM_CNF.toCbor()

        /** The claims of RFC 8392 §3.1, each a parameter of the constructor. */
        private val OWN_CLAIMS: Set<CborValue> = (CLAIM_ISSUER..CLAIM_CWT_ID).mapTo(HashSet()) { it.toCbor() }

        /** RFC 8392 §3: claim keys are "integers or text strings". */
        private fun isClaimKey(label: CborValue): Boolean = label is CborInt || label is CborText

        /** Whether the `cnf` claim [confirmation] names a key in a way that has a property here. */
        private fun isReadable(confirmation: CborMap): Boolean =
            confirmation[CNF_COSE_KEY] != null || confirmation[CNF_KEY_ID] != null

        /** Far more items than a credential has, and few enough that decoding hostile input costs little. */
        private const val MAX_ITEMS = 1024

        /** How much of a name [toString] shows. */
        private const val PRINTED_LENGTH = 64

        /**
         * Decodes a claims set. Claims without a property here are kept in [otherClaims].
         *
         * The encoding must be strict ([CborStrictness.STRICT]): every length in its shortest form, and no map with the
         * same key twice, which RFC 9052 §9 forbids to process. Both sides of EDHOC hash the same bytes, so they must
         * also read the same key in them.
         *
         * @throws CborException for anything else, a claim named here with the wrong type included. **Times are whole
         *   seconds.** RFC 8392 §2 allows a fraction, which is a floating-point value. kcoap reads none, and no integer
         *   beyond 2^63 - 1 and no item of indefinite length either (ADR 0017). It refuses a claims set that has one
         *   anywhere, also in a claim without a property here, which RFC 8392 §3 would have it ignore.
         */
        @Throws(KcoapException::class)
        public fun decode(bytes: ByteArray): CwtClaimsSet {
            val claims = Cbor.decode(bytes, CborStrictness.STRICT, MAX_ITEMS).asMap()
            if (!claims.entries.all { isClaimKey(it.first) }) {
                throw CborException("A claim's label is no integer and no text")
            }
            val cnf = claims[CNF]?.asMap()
            val key = cnf?.get(CNF_COSE_KEY)?.asMap()
            // RFC 8747 §3.1: cnf represents a single key, so at most one of the two forms is present.
            if (key != null && cnf[CNF_ENCRYPTED_COSE_KEY] != null) {
                throw CborException("cnf claim with more than one key")
            }
            val keyId = cnf?.get(CNF_KEY_ID)?.asBytes()
            val hasConfirmation = cnf != null && isReadable(cnf)
            return CwtClaimsSet(
                subject = claims[CLAIM_SUBJECT]?.asText(),
                confirmationKey = key?.let(CoseKey::fromCbor),
                issuer = claims[CLAIM_ISSUER]?.asText(),
                audience = audienceOf(claims[CLAIM_AUDIENCE]),
                expirationTime = timeOf(claims[CLAIM_EXPIRATION_TIME]),
                notBefore = timeOf(claims[CLAIM_NOT_BEFORE]),
                issuedAt = timeOf(claims[CLAIM_ISSUED_AT]),
                cwtId = claims[CLAIM_CWT_ID]?.asBytes(),
                confirmationKeyId = keyId,
                otherClaims = CborMap(
                    claims.entries.filter { (label, _) -> label !in OWN_CLAIMS && !(label == CNF && hasConfirmation) },
                ),
                originalEncoding = bytes.copyOf(),
            )
        }

        /**
         * One text string or an array of them (RFC 8392 §3.1.3). An empty array is a claims set for nobody
         * (RFC 7519 §4.1.3) and must not read as one that names no audience.
         */
        private fun audienceOf(value: CborValue?): List<String> = when (value) {
            null -> emptyList()
            is CborArray -> value.items.map(CborValue::asText).ifEmpty {
                throw CborException("aud claim without an audience")
            }
            else -> listOf(value.asText())
        }

        /** A NumericDate, seconds since 1970-01-01T00:00:00Z without tag 1 (RFC 8392 §2). */
        private fun timeOf(value: CborValue?): Instant? = value?.let { Instant.fromEpochSeconds(it.asLong()) }

        private fun Instant.wholeSeconds(): Instant = Instant.fromEpochSeconds(epochSeconds)
    }
}
