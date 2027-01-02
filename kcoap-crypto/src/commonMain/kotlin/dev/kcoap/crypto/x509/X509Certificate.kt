package dev.kcoap.crypto.x509

import dev.kcoap.common.KcoapException
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import kotlin.time.Instant

/**
 * An X.509 certificate (RFC 5280 §4.1), as far as kcoap's protocols and [X509PathValidator] need it: the subject
 * public key, the names and usages an application decides on, and the validity. EDHOC takes certificates as CRED_x and
 * in `x5chain` (RFC 9528 §3.5.2, RFC 9360, Appendix D.2); DTLS certificate mode will take them in the same way.
 *
 * **A parsed certificate is not a trusted one.** Everything in it is what whoever made the bytes wrote there, until an
 * [X509PathValidator] has returned it or the application compared it with one it knows.
 *
 * The parser is strict: DER and not BER, one encoding for each value, no field and no extension twice, and dates and
 * names in the forms of RFC 5280. It recognizes the subject public key algorithms of [SubjectPublicKeyInfo] and reads
 * any signature algorithm, since a certificate that is pinned needs no signature kcoap can verify.
 */
public class X509Certificate private constructor(
    der: ByteArray,
    /** The type of the subject public key. */
    public val keyType: KeyType,
    publicKey: ByteArray,
    serialNumber: ByteArray,
    /** The first instant at which the certificate is valid. */
    public val notBefore: Instant,
    /** The last instant at which the certificate is valid; 9999-12-31T23:59:59Z stands for no end (§4.1.2.5). */
    public val notAfter: Instant,
    internal val issuer: DistinguishedName,
    internal val subject: DistinguishedName,
    internal val extensions: CertificateExtensions,
    internal val version: Int,
    internal val hasUniqueIdentifiers: Boolean,
    internal val signature: Signature,
) {
    private val encodedBytes = der.copyOf()
    private val publicKeyBytes = publicKey.copyOf()
    private val serialNumberBytes = serialNumber.copyOf()

    /** The DER encoding, which as a CBOR byte string is an EDHOC CRED_x (RFC 9528 §3.5.2). */
    public val encoded: ByteArray get() = encodedBytes.copyOf()

    /**
     * The subject public key in the raw encoding of [keyType]: an uncompressed SEC1 point `04 || x || y`
     * for P-256 and P-384, also when the certificate carries it compressed, and the plain key bytes
     * otherwise ([SubjectPublicKeyInfo.publicKey]).
     */
    public val publicKey: ByteArray get() = publicKeyBytes.copyOf()

    /**
     * The serial number, unique among the certificates of one issuer: a big-endian number in the fewest bytes, with a
     * leading zero byte when its highest bit is set. To look for one from a list, use [hasSerialNumber].
     */
    public val serialNumber: ByteArray get() = serialNumberBytes.copyOf()

    /**
     * Whether the serial number is [hex], written as any tool writes it: in upper or lower case, with or without colons
     * and leading zeros. For refusing certificates that are known to be revoked, where a comparison of texts that
     * differ only in their form would go on trusting them.
     *
     * @throws IllegalArgumentException when [hex] is no hexadecimal number.
     */
    public fun hasSerialNumber(hex: String): Boolean {
        val digits = hex.replace(":", "")
        require(digits.isNotEmpty() && digits.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            "Not a serial number in hex: $hex"
        }
        return serialNumberBytes.toHex().trimStart('0').equals(digits.trimStart('0'), ignoreCase = true)
    }

    /**
     * The subject's commonName (OID 2.5.4.3), when it is a UTF8, printable or IA5 string. Null when the subject has
     * several: nothing says which of them an issuer checked. It may hold any character, line breaks included; [toString]
     * has a form for logs.
     */
    public val subjectCommonName: String? get() = subject.commonName

    /**
     * The text of the subject's attribute of the type [oid], in the usual form with dots, such as `2.5.4.5` for a serial
     * number or an identifier of your own under `1.3.6.1.4.1`. For devices whose identity is neither in the commonName nor
     * in [subjectAlternativeNames]:
     *
     * ```
     * X509PathValidator(crypto, anchors, { certificate -> certificate.subjectAttribute(DEVICE_ID) == expected })
     * ```
     *
     * Null when there is no such attribute, when there are several, as nothing says which of them the issuer checked, and
     * when its value is no UTF8, printable or IA5 string, or not a valid one. A text may hold any character, line breaks
     * included.
     *
     * @throws IllegalArgumentException when [oid] is no object identifier.
     */
    public fun subjectAttribute(oid: String): String? = subject.attribute(oid)

    /** The text of the issuer's attribute of the type [oid], under the same rules as [subjectAttribute]. */
    public fun issuerAttribute(oid: String): String? = issuer.attribute(oid)

    /** The names in the subjectAltName extension; empty when there is none. */
    public val subjectAlternativeNames: List<SubjectAlternativeName> get() = extensions.alternativeNames

    /** What the key may be used for, or null when the certificate does not restrict it (§4.2.1.3). */
    public val keyUsage: Set<KeyUsage>? get() = extensions.keyUsage

    /** The purposes the certificate is for, or null when it does not restrict them (§4.2.1.12). */
    public val extendedKeyUsage: Set<KeyPurpose>? get() = extensions.purposes

    /** Whether the subject is a certification authority (basicConstraints, §4.2.1.9). */
    public val isCertificateAuthority: Boolean get() = extensions.isAuthority

    /** Whether the subject issued this certificate to itself, for a new key for example (RFC 5280 §6.1). */
    internal val isSelfIssued: Boolean get() = issuer == subject

    override fun equals(other: Any?): Boolean =
        other is X509Certificate && encodedBytes.contentEquals(other.encodedBytes)

    override fun hashCode(): Int = encodedBytes.contentHashCode()

    override fun toString(): String = "X509Certificate($keyType, CN=${subjectCommonName?.let(::printable)})"

    /** [name] for a line of a log, short and without what could end the line: before validation, a peer chose it. */
    private fun printable(name: String): String =
        name.take(PRINTED_NAME_LENGTH).map { if (it in ' '..'~') it else '?' }.joinToString("")

    /** What the issuer signed and how; the arrays are this package's own and not changed. */
    internal class Signature(
        /** The TBSCertificate, as encoded. */
        val signedData: ByteArray,
        /** The algorithm, or null for one kcoap does not verify, such as RSA. */
        val algorithm: SignatureAlgorithm?,
        /** Whether the signed algorithm identifier is the one outside the signed data, as §4.1.1.2 requires. */
        val isAlgorithmSigned: Boolean,
        /** The signature as X.509 encodes it: DER for ECDSA. */
        val value: ByteArray,
    )

    public companion object {
        /**
         * Parses a DER certificate, with no bytes after it (RFC 5280 §4.1).
         *
         * @throws CertificateFormatException for malformed DER, a structure that is not a certificate, or a
         *   subject public key [SubjectPublicKeyInfo.decode] rejects. Nothing else, whatever the input.
         */
        @Throws(KcoapException::class)
        public fun parse(der: ByteArray): X509Certificate {
            val outer = DerReader(der)
            val certificate = outer.read(DerReader.SEQUENCE).reader()
            outer.expectEnd("the certificate")
            val signedData = certificate.read(DerReader.SEQUENCE)
            val algorithm = certificate.read(DerReader.SEQUENCE).encoded()
            val signatureValue = certificate.readBytesOfBitString("certificate signature")
            certificate.expectEnd("the certificate signature")

            val tbs = signedData.reader()
            val version = version(tbs)
            val serialNumber = tbs.readInteger()
            val signedAlgorithm = tbs.read(DerReader.SEQUENCE).encoded()
            val issuer = DistinguishedName.read(tbs)
            val validity = tbs.read(DerReader.SEQUENCE).reader()
            val notBefore = CertificateTime.read(validity)
            val notAfter = CertificateTime.read(validity)
            validity.expectEnd("the validity")
            val subject = DistinguishedName.read(tbs)
            val (keyType, publicKey) = SubjectPublicKeyInfo.read(tbs.read(DerReader.SEQUENCE).reader())
            val issuerId = tbs.readOptional(ISSUER_UNIQUE_ID)
            val subjectId = tbs.readOptional(SUBJECT_UNIQUE_ID)
            val extensions = tbs.readOptional(EXTENSIONS)?.reader()?.let { field ->
                CertificateExtensions.read(field).also { field.expectEnd("the certificate extensions") }
            }
            tbs.expectEnd("the certificate's fields")
            // §4.1.2.8, §4.1.2.9: each came with its version of X.509.
            ensure(version >= 2 || (issuerId == null && subjectId == null)) { "Unique identifiers in a v1 certificate" }
            ensure(version == 3 || extensions == null) { "Extensions in a v$version certificate" }

            val signature = Signature(
                signedData.encoded(),
                SIGNATURE_ALGORITHMS.entries.firstOrNull { (_, encoded) -> encoded.contentEquals(algorithm) }?.key,
                isAlgorithmSigned = algorithm.contentEquals(signedAlgorithm),
                signatureValue,
            )
            return X509Certificate(
                der, keyType, publicKey, serialNumber, notBefore, notAfter, issuer, subject,
                extensions ?: CertificateExtensions.NONE, version, issuerId != null || subjectId != null, signature,
            )
        }

        /** `[0] EXPLICIT Version DEFAULT v1`, as 1, 2 or 3. DER leaves the default out: an encoded v1 is malformed. */
        private fun version(tbs: DerReader): Int {
            val field = tbs.readOptional(VERSION)?.reader() ?: return 1
            val number = field.readInteger()
            field.expectEnd("the certificate version")
            ensure(number.size == 1 && number[0] in 1..2) { "Unknown certificate version" }
            return number[0] + 1
        }

        private const val PRINTED_NAME_LENGTH = 64

        private val VERSION = DerReader.contextConstructed(0)
        private val ISSUER_UNIQUE_ID = DerReader.contextPrimitive(1)
        private val SUBJECT_UNIQUE_ID = DerReader.contextPrimitive(2)
        private val EXTENSIONS = DerReader.contextConstructed(3)

        /**
         * The whole AlgorithmIdentifiers of the signatures kcoap verifies, each a SEQUENCE of the OID alone: none of
         * them may have parameters, not even NULL (RFC 5758 §3.2 for ECDSA, RFC 8410 §3 for Ed25519, RFC 9881 §2 for
         * ML-DSA).
         */
        private val SIGNATURE_ALGORITHMS = mapOf(
            SignatureAlgorithm.ES256 to "300a06082a8648ce3d040302".hexToBytes(), // ecdsa-with-SHA256
            SignatureAlgorithm.ES384 to "300a06082a8648ce3d040303".hexToBytes(), // ecdsa-with-SHA384
            SignatureAlgorithm.EDDSA to "300506032b6570".hexToBytes(), // id-Ed25519
            SignatureAlgorithm.ML_DSA_44 to "300b0609608648016503040311".hexToBytes(),
            SignatureAlgorithm.ML_DSA_65 to "300b0609608648016503040312".hexToBytes(),
            SignatureAlgorithm.ML_DSA_87 to "300b0609608648016503040313".hexToBytes(),
        )
    }
}
