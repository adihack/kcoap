package dev.kcoap.crypto.x509

import dev.kcoap.crypto.CertificateRefusal
import dev.kcoap.crypto.CertificateValidation
import dev.kcoap.crypto.CertificateValidator
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.EcdsaSignatureCodec
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.UnsupportedAlgorithmException
import dev.kcoap.crypto.isEd25519KeyOfLowOrder
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * Validates the certificate chain of a peer (RFC 5280 §6) in the profile for constrained devices of RFC 7925 §4.4, with
 * the same common code on every platform. The operating system's trust store is never asked.
 *
 * ```
 * val validator = X509PathValidator(
 *     crypto = crypto,
 *     trustAnchors = listOf(X509Certificate.parse(fleetRootDer)),
 *     identity = ExpectedIdentity.dnsName("gateway.example.com"),
 * )
 * ```
 *
 * **It does not check revocation.** There is no OCSP and no CRL, as in RFC 7925 §4.4.3: a certificate whose private key
 * was stolen stays valid until it expires. Issue short-lived certificates, or refuse the serial numbers you know to be
 * revoked in [identity] ([X509Certificate.hasSerialNumber]). Do not go by a hash of the certificate: whoever has one
 * that is signed with ECDSA can turn that signature into a second valid one. [identity] sees only the peer's own
 * certificate: to distrust an authority between it and a trust anchor, replace that anchor.
 *
 * A chain is accepted when all of this holds:
 *
 * - It is in order, end entity first and each certificate followed by its issuer's, with nothing else in it. The last
 *   one is issued by one of the [trustAnchors], or is one of them, sent along. No certificate appears twice, and there
 *   are at most [maxChainLength].
 * - Every signature verifies: ECDSA on P-256 with SHA-256 or on P-384 with SHA-384, Ed25519, and ML-DSA where the
 *   backend has it. No RSA, no SHA-1, and no other pair of curve and hash: OpenSSL signs with SHA-256 unless told
 *   otherwise, so an authority with a P-384 key needs its option `-sha384`.
 * - The clock is within the validity of every certificate and of the trust anchor.
 * - Every issuer, the trust anchor too, is an authority (basicConstraints) whose key may sign certificates (keyUsage,
 *   if it has one), and no pathLenConstraint is exceeded. The end entity is not an authority.
 * - The keyUsage of the end entity, if it has one, allows signatures or key agreement, whichever its key can do.
 * - One of the [purposes] is allowed by every certificate that names any (extendedKeyUsage), the trust anchor included.
 * - The end entity is the expected [identity], which is asked last.
 *
 * What it does not know, it refuses: critical extensions other than basicConstraints, keyUsage, extendedKeyUsage and
 * subjectAltName, and name constraints, policy constraints and inhibitAnyPolicy also when they are not critical. A
 * certificate must be an X.509 v3 one without unique identifiers, with a positive serial number of up to 20 bytes. Its
 * key must not be an Ed25519 one of low order, for which anybody can write signatures (RFC 8032 has no rule for them).
 *
 * The chain comes from a peer that is not authenticated yet, so its cost is bounded: the size and number of the
 * certificates is checked before they are parsed, and everything else before a signature is. Signatures are verified
 * from the trust anchor down, so a chain that no anchor issued costs one verification for each anchor of that name.
 *
 * An instance has no state and may be shared.
 *
 * @property trustAnchors the certificates of the authorities whose word is taken, compared by name and key. Their own
 *   signature is not checked: they are trusted because they are configured here.
 * @property identity whom the end-entity certificate must name.
 * @property purposes which purposes a certificate may name, when it names any. A certificate for TLS clients, for
 *   example, needs [KeyPurpose.CLIENT_AUTH] here. None by default, because EDHOC has registered none of its own: then
 *   only certificates without extendedKeyUsage, or with anyExtendedKeyUsage, are accepted.
 * @property maxChainLength the most certificates a peer may send, the trust anchor included if it sends that. RFC 7925
 *   §4.4.4 asks for at least 3 without the trust anchor.
 * @throws IllegalArgumentException when there is no trust anchor, or one of them can never validate a chain.
 */
public class X509PathValidator(
    private val crypto: CryptoBackend,
    trustAnchors: List<X509Certificate>,
    public val identity: ExpectedIdentity,
    purposes: Set<KeyPurpose> = emptySet(),
    private val clock: Clock = Clock.System,
    public val maxChainLength: Int = DEFAULT_MAX_CHAIN_LENGTH,
) : CertificateValidator {
    public val trustAnchors: List<X509Certificate> = trustAnchors.toList()
    public val purposes: Set<KeyPurpose> = purposes.toSet()

    init {
        require(this.trustAnchors.isNotEmpty()) { "Without a trust anchor no chain is trusted" }
        require(maxChainLength >= 1) { "A chain has at least one certificate" }
        for (anchor in this.trustAnchors) {
            try {
                checkProfile(anchor, "The trust anchor")
                checkIssuer(anchor, "The trust anchor")
            } catch (e: Refusal) {
                throw IllegalArgumentException("$anchor cannot be a trust anchor: ${e.answer.detail}", e)
            }
        }
    }

    override suspend fun validate(chain: List<ByteArray>): CertificateValidation = try {
        CertificateValidation.Trusted(trustedEndEntityOf(chain))
    } catch (e: Refusal) {
        e.answer
    }

    /** The end entity of [chain] once every check has passed; the first that does not throws its [Refusal]. */
    private suspend fun trustedEndEntityOf(chain: List<ByteArray>): X509Certificate {
        val path = pathOf(chain)
        val endEntity = path.first()
        val now = clock.now()
        path.forEachIndexed { index, certificate -> checkCertificate(certificate, "Certificate $index", now) }
        for (index in 1..path.lastIndex) {
            if (path[index].subject != path[index - 1].issuer) {
                refuse(CertificateRefusal.CHAIN, "Certificate $index is not the issuer of the one before it")
            }
            checkIssuer(path[index], "Certificate $index")
        }
        checkEndEntity(endEntity)
        verifySignatures(path, now)
        if (!identity.matches(endEntity)) {
            val expected = (identity as? NamedIdentity)?.let { ": $it" }.orEmpty()
            refuse(CertificateRefusal.IDENTITY, "The certificate does not name the expected peer$expected")
        }
        return endEntity
    }

    /** The certificates of [chain] without the trust anchor, which RFC 5280 §6.1 does not count as part of the path. */
    private fun pathOf(chain: List<ByteArray>): List<X509Certificate> {
        if (chain.isEmpty()) refuse(CertificateRefusal.CHAIN, "An empty chain")
        if (chain.size > maxChainLength) {
            refuse(CertificateRefusal.CHAIN, "A chain of ${chain.size} certificates, more than $maxChainLength")
        }
        if (chain.any { it.size > MAX_CERTIFICATE_SIZE }) {
            refuse(CertificateRefusal.CHAIN, "A certificate of more than $MAX_CERTIFICATE_SIZE bytes")
        }
        for (index in chain.indices) {
            if ((0 until index).any { chain[it].contentEquals(chain[index]) }) {
                refuse(CertificateRefusal.CHAIN, "Certificate $index is in the chain twice")
            }
        }
        val certificates = chain.mapIndexed { index, der ->
            try {
                X509Certificate.parse(der)
            } catch (e: CertificateFormatException) {
                refuse(CertificateRefusal.UNREADABLE, "Certificate $index cannot be read: ${e.message}")
            }
        }
        val anchorAt = certificates.indexOfFirst { it in trustAnchors }
        return when (anchorAt) {
            -1 -> certificates
            0 -> refuse(CertificateRefusal.CHAIN, "The peer's own certificate is a trust anchor")
            certificates.lastIndex -> certificates.dropLast(1)
            else -> refuse(CertificateRefusal.CHAIN, "Certificates after the trust anchor")
        }
    }

    /** What every certificate has to satisfy at [now], issuers and the end entity alike (RFC 5280 §6.1.3 (a) (2)). */
    private fun checkCertificate(certificate: X509Certificate, name: String, now: Instant) {
        checkProfile(certificate, name)
        checkValidity(certificate, name, now)
    }

    private fun checkValidity(certificate: X509Certificate, name: String, now: Instant) {
        if (now < certificate.notBefore) {
            refuse(CertificateRefusal.VALIDITY, "$name is not valid before ${certificate.notBefore}, and it is $now")
        }
        if (now > certificate.notAfter) {
            refuse(CertificateRefusal.VALIDITY, "$name expired at ${certificate.notAfter}, and it is $now")
        }
    }

    /** The fields and extensions a certificate may have here, whatever its place in the path. */
    private fun checkProfile(certificate: X509Certificate, name: String) {
        if (certificate.version != 3) {
            refuse(CertificateRefusal.UNSUPPORTED, "$name is an X.509 v${certificate.version} certificate, not v3")
        }
        if (certificate.hasUniqueIdentifiers) {
            refuse(CertificateRefusal.UNSUPPORTED, "$name has unique identifiers (RFC 5280 §4.1.2.8)")
        }
        val serialNumber = certificate.serialNumber
        if (serialNumber[0] < 0 || serialNumber.all { it.toInt() == 0 } || serialNumber.size > MAX_SERIAL_NUMBER_SIZE) {
            refuse(CertificateRefusal.UNSUPPORTED, "$name has no positive serial number of up to 20 bytes")
        }
        if (!certificate.signature.isAlgorithmSigned) {
            refuse(CertificateRefusal.SIGNATURE, "$name names two signature algorithms (RFC 5280 §4.1.1.2)")
        }
        if (certificate.issuer.isEmpty) {
            refuse(CertificateRefusal.UNSUPPORTED, "$name has no issuer (RFC 5280 §4.1.2.4)")
        }
        certificate.extensions.unsupported?.let { refuse(CertificateRefusal.UNSUPPORTED, "$name has a $it") }
        if (certificate.keyType == KeyType.ED25519 && isEd25519KeyOfLowOrder(certificate.publicKey)) {
            refuse(CertificateRefusal.UNSUPPORTED, "$name has an Ed25519 key of low order, for which anybody can sign")
        }
        val named = certificate.extendedKeyUsage
        if (named != null && KeyPurpose.ANY !in named && named.none { it in purposes }) {
            refuse(
                CertificateRefusal.USAGE,
                "$name is only for ${named.joinToString(limit = 3)}, not for a purpose of this validator",
            )
        }
    }

    /** Whether [certificate] may issue others (RFC 5280 §6.1.4 (k) and (n)). */
    private fun checkIssuer(certificate: X509Certificate, name: String) {
        if (!certificate.isCertificateAuthority) {
            refuse(CertificateRefusal.CONSTRAINTS, "$name is not a certification authority's")
        }
        val usages = certificate.keyUsage
        if (usages != null && KeyUsage.KEY_CERT_SIGN !in usages) {
            refuse(CertificateRefusal.CONSTRAINTS, "$name does not allow its key to sign certificates")
        }
        if (certificate.subject.isEmpty) {
            refuse(CertificateRefusal.CONSTRAINTS, "$name is an authority's without a name (RFC 5280 §4.1.2.6)")
        }
        if (certificate.keyType in KEY_AGREEMENT_ONLY) {
            refuse(CertificateRefusal.CONSTRAINTS, "$name has a ${certificate.keyType} key, which signs nothing")
        }
    }

    private fun checkEndEntity(certificate: X509Certificate) {
        if (certificate.isCertificateAuthority) {
            refuse(CertificateRefusal.CONSTRAINTS, "The peer's own certificate is a certification authority's")
        }
        val usages = certificate.keyUsage
        if (usages != null) {
            val signs = KeyUsage.DIGITAL_SIGNATURE in usages && certificate.keyType !in KEY_AGREEMENT_ONLY
            val agrees = KeyUsage.KEY_AGREEMENT in usages &&
                (certificate.keyType in KEY_AGREEMENT_ONLY || certificate.keyType in SIGNATURE_OR_KEY_AGREEMENT)
            if (!signs && !agrees) {
                refuse(CertificateRefusal.USAGE, "The peer's key may be used neither to sign nor for key agreement")
            }
        }
        // An empty subject is allowed only when the names are where nobody can pass over them (RFC 5280 §4.1.2.6).
        if (certificate.subject.isEmpty && !certificate.extensions.hasCriticalAlternativeNames) {
            refuse(CertificateRefusal.UNSUPPORTED, "The peer's certificate names nobody")
        }
    }

    /** Finds the trust anchor that issued [path] and verifies the signatures from there down to the end entity. */
    private suspend fun verifySignatures(path: List<X509Certificate>, now: Instant) {
        val last = path.last()
        val candidates = trustAnchors.filter { it.subject == last.issuer }
        if (candidates.isEmpty()) {
            refuse(CertificateRefusal.UNTRUSTED, "The chain ends at an issuer that is no trust anchor")
        }
        // An authority may have several anchors, an old and a new key for example, of which one has to do.
        var failure: Refusal? = null
        val isIssuedByAnchor = candidates.any { anchor ->
            try {
                checkValidity(anchor, "The trust anchor", now)
                checkPathLength(path, anchor)
                checkPurposes(path + anchor)
                verifySignature(last, path.lastIndex, anchor)
                true
            } catch (e: Refusal) {
                failure = failure ?: e
                false
            }
        }
        if (!isIssuedByAnchor) throw checkNotNull(failure)
        for (index in path.lastIndex - 1 downTo 0) verifySignature(path[index], index, path[index + 1])
    }

    /** RFC 5280 §6.1.4 (l) and (m), with the limit of the [anchor] to begin with. */
    private fun checkPathLength(path: List<X509Certificate>, anchor: X509Certificate) {
        var remaining = anchor.extensions.pathLengthConstraint ?: Int.MAX_VALUE
        for (index in path.lastIndex downTo 1) {
            val authority = path[index]
            if (!authority.isSelfIssued && remaining-- == 0) {
                refuse(CertificateRefusal.CONSTRAINTS, "More authorities in the chain than one of them allows")
            }
            remaining = minOf(remaining, authority.extensions.pathLengthConstraint ?: Int.MAX_VALUE)
        }
    }

    /**
     * Whether [certificates] have a purpose in common. Each has one of [purposes], or it had been refused before, but an
     * authority for one purpose must not issue for another only because both are welcome here.
     */
    private fun checkPurposes(certificates: List<X509Certificate>) {
        val named = certificates.mapNotNull { it.extendedKeyUsage }.filter { KeyPurpose.ANY !in it }
        if (named.isNotEmpty() && purposes.none { purpose -> named.all { purpose in it } }) {
            refuse(CertificateRefusal.USAGE, "An authority issued a certificate for a purpose it is not for itself")
        }
    }

    private suspend fun verifySignature(certificate: X509Certificate, index: Int, issuer: X509Certificate) {
        val algorithm = certificate.signature.algorithm
            ?: refuse(CertificateRefusal.UNSUPPORTED, "Certificate $index has a signature kcoap does not verify")
        if (algorithm.keyType != issuer.keyType) {
            if (algorithm.keyType in SIGNATURE_OR_KEY_AGREEMENT && issuer.keyType in SIGNATURE_OR_KEY_AGREEMENT) {
                // Valid, and what OpenSSL does with a P-384 key unless told otherwise, so say what helps.
                refuse(
                    CertificateRefusal.UNSUPPORTED,
                    "Certificate $index is signed by a ${issuer.keyType} key with the hash of $algorithm: " +
                        "kcoap verifies only P-256 with SHA-256 and P-384 with SHA-384",
                )
            }
            refuse(CertificateRefusal.SIGNATURE, "The issuer of certificate $index has no key for $algorithm")
        }
        val value = certificate.signature.value
        val signature = when (algorithm) {
            SignatureAlgorithm.ES256, SignatureAlgorithm.ES384 -> EcdsaSignatureCodec.fromDer(algorithm, value)
            else -> value
        }
        val isValid = try {
            signature != null && crypto.verify(algorithm, issuer.publicKey, certificate.signature.signedData, signature)
        } catch (_: UnsupportedAlgorithmException) {
            refuse(CertificateRefusal.UNSUPPORTED, "This crypto backend does not verify $algorithm")
        } catch (e: IllegalArgumentException) {
            // What CryptoBackend.verify throws for a key that is none, such as a point off its curve. Anything else is
            // a failure of the backend and not of the chain, and passes to the caller.
            refuse(CertificateRefusal.SIGNATURE, "The issuer of certificate $index has an unusable key: ${e.message}")
        }
        if (!isValid) refuse(CertificateRefusal.SIGNATURE, "The signature of certificate $index does not verify")
    }

    /** [detail] is cut, since it can quote what a peer sent, such as an object identifier of many kilobytes. */
    private fun refuse(reason: CertificateRefusal, detail: String): Nothing =
        throw Refusal(CertificateValidation.Refused(reason, detail.take(MAX_DETAIL_LENGTH)))

    /**
     * How a check says no. An exception inside this class, because a check that returned its answer could have it
     * overlooked; [validate] makes the answer of it.
     */
    private class Refusal(val answer: CertificateValidation.Refused) : Exception(answer.detail)

    override fun toString(): String =
        "X509PathValidator(${trustAnchors.size} trust anchors, identity=$identity, maxChainLength=$maxChainLength)"

    public companion object {
        /** Three certificates, as many as RFC 7925 §4.4.4 asks for, and the trust anchor that many peers send too. */
        public const val DEFAULT_MAX_CHAIN_LENGTH: Int = 4

        /** Well above a certificate with an ML-DSA-87 key and signature, 7.2 kB, and far below what costs time. */
        private const val MAX_CERTIFICATE_SIZE = 16_384

        /** Room for the longest domain name and the words around it. */
        private const val MAX_DETAIL_LENGTH = 400

        /** RFC 5280 §4.1.2.2. */
        private const val MAX_SERIAL_NUMBER_SIZE = 20

        private val KEY_AGREEMENT_ONLY = setOf(KeyType.X25519, KeyType.X448)
        private val SIGNATURE_OR_KEY_AGREEMENT = setOf(KeyType.P256, KeyType.P384)
    }
}
