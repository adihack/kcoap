package dev.kcoap.cose

import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborMap
import dev.kcoap.cbor.CborReader
import dev.kcoap.cbor.CborStrictness
import dev.kcoap.cbor.CborType
import dev.kcoap.cbor.CborWriter
import dev.kcoap.cbor.toCbor
import dev.kcoap.common.KcoapException
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.PrivateKey
import kotlin.coroutines.cancellation.CancellationException

/**
 * CBOR Web Tokens (RFC 8392): a [CwtClaimsSet] that an issuer signed, or authenticated with a key it shares with the
 * receiver.
 *
 * ```
 * // The issuer, once for each device, whose public key it was given:
 * val claims = CwtClaimsSet(
 *     subject = "device-17", confirmationKey = devicePublicKey, issuer = "fleet.example",
 *     audience = listOf("gateway.example"), issuedAt = now, expirationTime = now + 30.days,
 * )
 * val token = Cwt.sign(claims, issuerKeys.privateKey, crypto).encode()
 * ```
 *
 * [TrustedIssuers] checks a token. For a nested one, which is signed and then encrypted, encrypt [CoseSign1.encode]
 * with [CoseEncrypt0]; the receiver decrypts it and has the signed token.
 *
 * A token comes in three forms (RFC 8392 §6, §7.1): as a COSE message without a tag, with the tag of its message, which
 * is the usual one, and with tag 61 around that ([tagged]). Everything here that takes a token takes all three.
 */
public object Cwt {
    /** The CBOR tag of a CWT (RFC 8392 §6), which stands around the tag of the COSE message. */
    public const val TAG: Long = 61

    /**
     * [claims] in a COSE_Sign1 under the issuer's [key] (RFC 8392 §7.1).
     *
     * @param keyId a hint for the receiver which key of the issuer it is, in the unprotected bucket.
     * @throws IllegalArgumentException when [key] is of a type that does not sign.
     * @throws CoseException when the crypto backend lacks the algorithm of [key] or fails.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun sign(
        claims: CwtClaimsSet,
        key: PrivateKey,
        crypto: CryptoBackend,
        keyId: ByteArray? = null,
    ): CoseSign1 = CoseSign1.sign(claims.encoded, key, crypto, headers(keyId))

    /**
     * [claims] in a COSE_Mac0 under a [key] that the issuer shares with the receiver (RFC 8392 §7.1). **Whoever can
     * check such a token can issue one**, so give each receiver a key of its own, or sign.
     *
     * @param key [MacAlgorithm.keyLength] random bytes. It stays the caller's.
     * @param keyId a hint for the receiver which key it is, in the unprotected bucket.
     * @throws IllegalArgumentException when [key] has another length.
     * @throws CoseException when the crypto backend lacks the algorithm or fails.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun mac(
        claims: CwtClaimsSet,
        key: ByteArray,
        algorithm: MacAlgorithm,
        crypto: CryptoBackend,
        keyId: ByteArray? = null,
    ): CoseMac0 = CoseMac0.create(claims.encoded, key, algorithm, crypto, headers(keyId))

    /**
     * [token] with tag 61 around it, for a place where a CWT is not expected (RFC 8392 §6).
     *
     * @throws CborException when [token] is none, or has no tag of its COSE message, which must be there then.
     */
    @Throws(KcoapException::class)
    public fun tagged(token: ByteArray): ByteArray {
        val envelope = envelopeOf(token)
        val tag = envelope.messageTag ?: throw CborException("Tag $TAG stands only before the tag of a COSE message")
        return CborWriter().writeTag(TAG).writeTag(tag).writeEncoded(envelope.message).toByteArray()
    }

    /**
     * [token] without its tags, and otherwise byte for byte the same: the form of CRED_x in EDHOC (RFC 9528 §3.5.2).
     *
     * @throws CborException when [token] does not begin like a CWT for one signer or recipient. What follows is not
     *   looked at.
     */
    @Throws(KcoapException::class)
    public fun untagged(token: ByteArray): ByteArray = envelopeOf(token).message

    /**
     * What a signed or MACed [token] claims, **without checking who says so**: anybody can write such a token. For
     * looking at one, or at one's own; to trust a token, use a [CwtValidator].
     *
     * @throws CborException when [token] cannot be read, which an encrypted one cannot.
     */
    @Throws(KcoapException::class)
    public fun unverifiedClaims(token: ByteArray): CwtClaimsSet = unverifiedClaimsOf(envelopeOf(token).decode())

    internal fun unverifiedClaimsOf(message: CoseMessage): CwtClaimsSet =
        CwtClaimsSet.decode(message.content ?: throw CborException("The CWT is without its claims"))

    /** What the tags of [token] say about it (RFC 8392 §7.2 steps 2 and 3). */
    internal fun envelopeOf(token: ByteArray): Envelope {
        val reader = CborReader(token, strictness = CborStrictness.STRICT)
        var tag: Long? = null
        if (reader.peekType() == CborType.TAG) {
            tag = reader.readTag()
            if (tag == TAG) tag = reader.readTag()
            if (tag != CoseSign1.TAG && tag != CoseMac0.TAG && tag != CoseEncrypt0.TAG) {
                throw CborException("Tag $tag is not that of a CWT for one signer or recipient")
            }
        }
        if (reader.peekType() != CborType.ARRAY) throw CborException("A CWT is a COSE message, an array")
        return Envelope(tag, token.copyOfRange(reader.position, token.size))
    }

    /** A token's [message] without tags, and the tag it had, or null for none. */
    internal class Envelope(val messageTag: Long?, val message: ByteArray) {
        /** The message of a signed or MACed token, which have the same shape. */
        fun decode(): CoseMessage {
            if (messageTag == CoseEncrypt0.TAG) throw CborException("The claims of the CWT are encrypted")
            return CoseMessage.decode(message, "signed or MACed CWT", tag = null, size = 4)
        }
    }

    private fun headers(keyId: ByteArray?): CoseHeaders = CoseHeaders(
        unprotected = CborMap(listOfNotNull(keyId?.let { CoseHeader.KID.toCbor() to it.toCbor() })),
    )
}
