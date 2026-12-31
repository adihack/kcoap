package dev.kcoap.cose

import dev.kcoap.crypto.CryptoBackend

/**
 * An issuer of tokens whose word is taken, with one key of it. An issuer that changes its key is in the list of
 * [TrustedIssuers] twice, once for each, until the last token under the old one has expired.
 *
 * The key decides how a token of this issuer is checked: a public key takes only a signature of its own algorithm, a
 * shared one only its MAC.
 */
public class CwtIssuer private constructor(
    /**
     * The `iss` claim that a token under this key must have, character for character. Null is for an issuer that writes
     * none: its tokens must not have the claim then, so that it cannot pass for another issuer.
     */
    public val name: String?,
    internal val key: IssuerKey,
) {
    /**
     * An issuer that signs, by its public key.
     *
     * @param key when it has a `kid`, a token that names another one is not tried with it.
     * @throws IllegalArgumentException when [key] cannot verify a signature: by its type, `alg` or `key_ops`, or as an
     *   Ed25519 key of low order, under which anybody can sign.
     */
    public constructor(name: String?, key: CoseKey) : this(name, IssuerKey.Public(key)) {
        requireNotNull(key.verificationAlgorithm) { "$key verifies no signatures" }
    }

    override fun toString(): String = "CwtIssuer(${name ?: "without a name"}, $key)"

    public companion object {
        /**
         * An issuer that authenticates its tokens with a [key] it shares with this side. **Whoever has the key can
         * issue tokens**, this side included, so it is for an issuer that has another key for each receiver. Prefer a
         * public key.
         *
         * @param key [MacAlgorithm.keyLength] random bytes. It is copied, and the copy lives as long as this object.
         * @param keyId the `kid` of the key. A token that names another one is not tried with it.
         * @throws IllegalArgumentException when [key] has another length.
         */
        public fun withSharedKey(
            name: String?,
            key: ByteArray,
            algorithm: MacAlgorithm,
            keyId: ByteArray? = null,
        ): CwtIssuer {
            CoseMac0.requireLength(key, algorithm)
            return CwtIssuer(name, IssuerKey.Shared(key.copyOf(), algorithm, keyId?.copyOf()))
        }
    }
}

/** The key of an issuer, and with it the one kind of message that a token under it is. */
internal sealed class IssuerKey {
    /** The tag of that kind, which a token may leave out but not contradict. */
    abstract val messageTag: Long
    abstract val keyId: ByteArray?

    /** The payload of [message], a token without tags, once it is verified. Throws what `verify` and `decode` throw. */
    abstract suspend fun verify(message: ByteArray, crypto: CryptoBackend): ByteArray

    class Public(private val key: CoseKey) : IssuerKey() {
        override val messageTag get() = CoseSign1.TAG
        override val keyId get() = key.kid

        override suspend fun verify(message: ByteArray, crypto: CryptoBackend): ByteArray =
            CoseSign1.decode(message).verify(key, crypto)

        override fun toString(): String = key.toString()
    }

    class Shared(private val key: ByteArray, private val algorithm: MacAlgorithm, override val keyId: ByteArray?) :
        IssuerKey() {
        override val messageTag get() = CoseMac0.TAG

        override suspend fun verify(message: ByteArray, crypto: CryptoBackend): ByteArray =
            CoseMac0.decode(message).verify(key, algorithm, crypto)

        override fun toString(): String = "a shared key for $algorithm"
    }
}
