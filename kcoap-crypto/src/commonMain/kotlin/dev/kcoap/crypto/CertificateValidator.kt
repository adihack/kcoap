package dev.kcoap.crypto

import dev.kcoap.crypto.x509.X509Certificate

/**
 * Decides whether the X.509 chain a peer presents is trusted. Shared by EDHOC (`x5chain`, `x5t`) and DTLS/TLS
 * certificate mode.
 *
 * [dev.kcoap.crypto.x509.X509PathValidator] is the implementation kcoap ships, the same common code on every platform:
 * it validates the path to an explicit trust anchor and that the certificate is the expected peer's. Implement this
 * interface to use the trust store of an operating system, or wrap that class to add a check of your own.
 *
 * Trust has to be said: only [CertificateValidation.Trusted], with the certificate that was validated, is trust. A check
 * that was forgotten, or whose answer was not looked at, does not compile.
 */
public fun interface CertificateValidator {
    /**
     * Whether [chain] is trusted. The caller takes the peer's key and names from the certificate in the answer, not from
     * what was sent, and checks that its `keyUsage` allows what it does with the key, which only the caller knows; EDHOC
     * does both.
     *
     * An exception means that the check itself failed, for example because a trust store could not be read. It is never
     * trust: EDHOC ends the session.
     *
     * @param chain DER certificates as the peer sent them, end entity first. Nothing about them is trusted or bounded.
     */
    public suspend fun validate(chain: List<ByteArray>): CertificateValidation
}

/** The answer of a [CertificateValidator]. */
public sealed class CertificateValidation {
    /**
     * The chain is trusted.
     *
     * @property certificate the end-entity certificate of the chain, its first one.
     */
    public class Trusted(public val certificate: X509Certificate) : CertificateValidation() {
        override fun toString(): String = "Trusted($certificate)"
    }

    /**
     * The chain is not trusted. The peer is not told why: it would learn what is trusted here.
     *
     * @property reason what is wrong with the chain, for an application that counts or reports it.
     * @property detail the same in words, for the log of this side.
     */
    public class Refused(public val reason: CertificateRefusal, public val detail: String) : CertificateValidation() {
        override fun toString(): String = "Refused($reason: $detail)"
    }
}

/** Why a chain is not trusted ([CertificateValidation.Refused.reason]). More may follow, so keep an `else`. */
public enum class CertificateRefusal {
    /**
     * A certificate that cannot be read: malformed DER, a structure RFC 5280 does not allow, or a key of an algorithm
     * kcoap does not know, such as RSA.
     */
    UNREADABLE,

    /**
     * A certificate that uses something kcoap does not process, such as an unknown critical extension, name constraints
     * or a signature algorithm it, or the crypto backend, does not verify.
     */
    UNSUPPORTED,

    /** Not a chain: empty, too long or too large, out of order, or with certificates that do not belong to it. */
    CHAIN,

    /** The chain leads to no trust anchor. */
    UNTRUSTED,

    /** A signature that does not verify. */
    SIGNATURE,

    /** A certificate, or the trust anchor, is not valid yet or no longer. */
    VALIDITY,

    /** A certificate that may not issue others did, or a path is longer than an authority in it allows. */
    CONSTRAINTS,

    /** The certificate is not for this use of its key (keyUsage, extendedKeyUsage). */
    USAGE,

    /** The certificate is valid, and another peer's. */
    IDENTITY,

    /** Revoked, or refused for a reason of the application's own validator. */
    OTHER,
}
