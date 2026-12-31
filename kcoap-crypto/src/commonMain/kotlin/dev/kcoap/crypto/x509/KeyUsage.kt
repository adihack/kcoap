package dev.kcoap.crypto.x509

/**
 * What the key of a certificate may be used for: the bits of the keyUsage extension (RFC 5280 §4.2.1.3), in the
 * order of their numbers. A certificate with that extension allows nothing it does not name.
 */
public enum class KeyUsage {
    /** Verifying signatures other than those on certificates and revocation lists: EDHOC's and DTLS's signatures. */
    DIGITAL_SIGNATURE,

    /** nonRepudiation, which newer editions of X.509 call contentCommitment. */
    CONTENT_COMMITMENT,
    KEY_ENCIPHERMENT,
    DATA_ENCIPHERMENT,

    /** Diffie-Hellman: EDHOC's static keys. */
    KEY_AGREEMENT,

    /** Verifying the signatures on certificates. */
    KEY_CERT_SIGN,

    /** Verifying the signatures on revocation lists. */
    CRL_SIGN,
    ENCIPHER_ONLY,
    DECIPHER_ONLY,
    ;

    internal companion object {
        /**
         * Reads a KeyUsage, a BIT STRING with named bits: DER leaves the zero bits at its end out (X.690 §11.2.2), and
         * at least one bit is set (RFC 5280 §4.2.1.3).
         */
        fun read(reader: DerReader): Set<KeyUsage> {
            val content = reader.read(DerReader.BIT_STRING).content()
            ensure(content.size in 2..3) { "A key usage names 1 to ${entries.size} bits" }
            val unusedBits = content[0].toInt()
            val last = content.last().toInt() and 0xFF
            // The last used bit is the lowest one set, so there is neither a zero bit too many nor a set unused one.
            ensure(last != 0 && unusedBits == last.countTrailingZeroBits()) { "Non-minimal key usage" }
            val usages = mutableSetOf<KeyUsage>()
            for (bit in 0 until (content.size - 1) * 8 - unusedBits) {
                if (content[1 + bit / 8].toInt() and (0x80 ushr (bit % 8)) == 0) continue
                usages += entries.getOrNull(bit) ?: throw CertificateFormatException("Unknown key usage bit $bit")
            }
            return usages
        }
    }
}
