package dev.kcoap.crypto.x509

/**
 * The extensions of a certificate (RFC 5280 §4.2): the ones this package reads, and what it must not pass over in the
 * others.
 */
internal class CertificateExtensions private constructor(
    val keyUsage: Set<KeyUsage>?,
    val purposes: Set<KeyPurpose>?,
    val alternativeNames: List<SubjectAlternativeName>,
    /** Whether the certificate has names in a subjectAltName that is critical, as an empty subject requires. */
    val hasCriticalAlternativeNames: Boolean,
    /** Whether basicConstraints says that the subject is a certification authority. */
    val isAuthority: Boolean,
    /** pathLenConstraint: how many further authorities may follow this one; null for no limit of its own. */
    val pathLengthConstraint: Int?,
    /**
     * Why this certificate cannot be validated, if so: it has a critical extension that kcoap does not know (§4.2), or
     * one that limits what an authority may issue and that kcoap does not check.
     */
    val unsupported: String?,
) {
    companion object {
        val NONE = CertificateExtensions(null, null, emptyList(), false, false, null, null)

        /** `Extensions ::= SEQUENCE SIZE (1..MAX) OF Extension`. */
        fun read(reader: DerReader): CertificateExtensions {
            val extensions = reader.read(DerReader.SEQUENCE).reader()
            ensure(!extensions.isAtEnd) { "Empty certificate extensions" }
            val seen = mutableSetOf<String>()
            var keyUsage: Set<KeyUsage>? = null
            var purposes: Set<KeyPurpose>? = null
            var alternativeNames = emptyList<SubjectAlternativeName>()
            var hasCriticalAlternativeNames = false
            var constraints = NOT_AN_AUTHORITY
            var unsupported: String? = null
            while (!extensions.isAtEnd) {
                val extension = extensions.read(DerReader.SEQUENCE).reader()
                val oid = extension.readObjectIdentifier()
                val isCritical = extension.readFlag()
                val value = DerReader(extension.read(DerReader.OCTET_STRING).content())
                extension.expectEnd("a certificate extension")
                // §4.2: a certificate must not include more than one instance of an extension. Two readers could pick
                // different ones.
                ensure(seen.add(oid)) { "Certificate extension $oid appears twice" }
                when (oid) {
                    KEY_USAGE -> keyUsage = KeyUsage.read(value)
                    EXTENDED_KEY_USAGE -> purposes = purposes(value)
                    SUBJECT_ALTERNATIVE_NAME -> {
                        alternativeNames = SubjectAlternativeName.readAll(value)
                        hasCriticalAlternativeNames = isCritical
                    }
                    BASIC_CONSTRAINTS -> constraints = basicConstraints(value)
                    else -> {
                        val restriction = RESTRICTIONS[oid]
                        if (restriction != null) {
                            unsupported = "$restriction, which kcoap does not check"
                        } else if (isCritical) {
                            unsupported = "critical extension $oid, which kcoap does not know"
                        }
                        continue // Its value is not kcoap's to read.
                    }
                }
                value.expectEnd("the value of certificate extension $oid")
            }
            val (isAuthority, pathLength) = constraints
            return CertificateExtensions(
                keyUsage, purposes, alternativeNames, hasCriticalAlternativeNames, isAuthority, pathLength, unsupported,
            )
        }

        /** `ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX) OF KeyPurposeId` (§4.2.1.12). */
        private fun purposes(value: DerReader): Set<KeyPurpose> {
            val ids = value.read(DerReader.SEQUENCE).reader()
            ensure(!ids.isAtEnd) { "Empty extendedKeyUsage" }
            return buildSet { while (!ids.isAtEnd) add(KeyPurpose(ids.readObjectIdentifier())) }
        }

        /** `SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER (0..MAX) OPTIONAL }` (§4.2.1.9). */
        private fun basicConstraints(value: DerReader): Pair<Boolean, Int?> {
            val fields = value.read(DerReader.SEQUENCE).reader()
            val isAuthority = fields.readFlag()
            if (fields.isAtEnd) return isAuthority to null
            val length = fields.readInteger()
            fields.expectEnd("basicConstraints")
            ensure(isAuthority) { "A path length for a certificate that is no authority" }
            ensure(length[0] >= 0) { "Negative path length" }
            // No path is as long as a number that does not fit.
            val pathLength = length.fold(0L) { value, byte -> minOf((value shl 8) or (byte.toLong() and 0xFF), LIMIT) }
            return true to pathLength.toInt()
        }

        private const val LIMIT = Int.MAX_VALUE.toLong()
        private val NOT_AN_AUTHORITY: Pair<Boolean, Int?> = false to null

        private const val SUBJECT_ALTERNATIVE_NAME = "551d11"
        private const val BASIC_CONSTRAINTS = "551d13"
        private const val KEY_USAGE = "551d0f"
        private const val EXTENDED_KEY_USAGE = "551d25"

        /**
         * Extensions that limit what may follow in a path. RFC 5280 has authorities mark them critical (§4.2.1.10,
         * §4.2.1.11, §4.2.1.14). One that did not still meant the limit, so kcoap does not pass over it either.
         */
        private val RESTRICTIONS = mapOf(
            "551d1e" to "name constraints",
            "551d24" to "policy constraints",
            "551d36" to "inhibitAnyPolicy",
        )
    }
}
