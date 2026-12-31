package dev.kcoap.cose

import dev.kcoap.crypto.HashAlgorithm

/** The HMAC algorithms of COSE_Mac0 (RFC 9053 §3.1, Table 3). */
public enum class MacAlgorithm(
    /** The value of the `alg` header parameter. */
    public val coseId: Int,
    internal val hash: HashAlgorithm,
    /** Length of the tag in bytes. */
    public val tagLength: Int,
) {
    /**
     * HMAC with SHA-256, cut to 64 bits. Short tags are for messages that somebody can try to forge a few times only.
     */
    HMAC_256_64(coseId = 4, HashAlgorithm.SHA_256, tagLength = 8),

    /** HMAC with SHA-256. */
    HMAC_256_256(coseId = 5, HashAlgorithm.SHA_256, tagLength = 32),

    /** HMAC with SHA-384. */
    HMAC_384_384(coseId = 6, HashAlgorithm.SHA_384, tagLength = 48),
    ;

    /**
     * Length of the key in bytes: that of the hash, as RFC 9053 §3.1 recommends. kcoap takes no other, since it cannot
     * tell a short key from a password.
     */
    public val keyLength: Int get() = hash.outputLength

    public companion object {
        /** The algorithm with [id] as its `alg`, or null when kcoap has none. */
        public fun fromCoseId(id: Int): MacAlgorithm? = entries.firstOrNull { it.coseId == id }
    }
}
