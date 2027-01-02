package dev.kcoap.crypto.backend

import dev.kcoap.common.hexToBytes
import dev.kcoap.common.wipe
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.SoftwarePrivateKey

// The raw private keys that pass between a SoftwarePrivateKey and the platform's cryptography.
//
// The platform takes and hands out private keys as byte arrays, and SoftwarePrivateKey takes and hands out
// copies, so each operation makes one more copy of the key. The backend wipes that copy as soon as the
// platform is done with it, as BouncyCastleCryptoBackend does. The platform's own key objects (JCA keys,
// say) cannot be wiped: this narrows the exposure of the key material, it does not remove it.

/**
 * Runs [block] on a copy of this key's raw material and wipes the copy afterwards, also when [block] throws.
 * The key itself keeps its material.
 *
 * @throws IllegalArgumentException when this is not a [SoftwarePrivateKey]: any other handle belongs to a
 *   different backend.
 * @throws IllegalStateException when the key was destroyed; [block] does not run.
 */
internal inline fun <T> PrivateKey.withRawKey(block: (raw: ByteArray) -> T): T {
    val software = this as? SoftwarePrivateKey
        ?: throw IllegalArgumentException("${this::class.simpleName} was not created by a software backend")
    val raw = software.encoded()
    try {
        return block(raw)
    } finally {
        raw.wipe()
    }
}

/** The public half of this key, if it is known. */
internal val PrivateKey.publicHalf: ByteArray? get() = (this as? SoftwarePrivateKey)?.publicKey

/**
 * The pair of [publicKey] and [raw], a private key of [type] the platform has just encoded. The private key keeps a
 * copy of its own, and [raw] is wiped.
 */
internal fun softwarePairOf(type: KeyType, publicKey: ByteArray, raw: ByteArray): KeyPair = try {
    KeyPair(publicKey, SoftwarePrivateKey(type, raw, publicKey))
} finally {
    raw.wipe()
}

/**
 * The PKCS#8 encoding (RFC 5208) of the P-256 or P-384 private key [raw] with its public half, an uncompressed point
 * (RFC 5915). The curve is named once, outside the inner structure: Safari refuses one that repeats it, and one without
 * the public half. The caller wipes the result.
 */
internal fun pkcs8Of(type: KeyType, raw: ByteArray, publicKey: ByteArray): ByteArray {
    val (beforePrivate, beforePublic) = when (type) {
        KeyType.P256 -> P256_PKCS8
        KeyType.P384 -> P384_PKCS8
        else -> throw IllegalArgumentException("$type is not a NIST curve")
    }
    val encoded = ByteArray(beforePrivate.size + raw.size + beforePublic.size + publicKey.size)
    beforePrivate.copyInto(encoded)
    raw.copyInto(encoded, beforePrivate.size)
    beforePublic.copyInto(encoded, beforePrivate.size + raw.size)
    publicKey.copyInto(encoded, encoded.size - publicKey.size)
    return encoded
}

// The DER before the private key, and between it and the public key. All lengths are fixed for a curve.
private val P256_PKCS8 =
    "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420".hexToBytes() to "a144034200".hexToBytes()
private val P384_PKCS8 =
    "3081b6020100301006072a8648ce3d020106052b8104002204819e30819b0201010430".hexToBytes() to "a164036200".hexToBytes()
