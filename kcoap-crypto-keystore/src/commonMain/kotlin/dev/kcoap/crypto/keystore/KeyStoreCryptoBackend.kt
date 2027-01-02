package dev.kcoap.crypto.keystore

import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.EcdhCurve
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.PrivateKey
import dev.kcoap.crypto.Sec1
import dev.kcoap.crypto.SignatureAlgorithm

/**
 * [CryptoBackend] for private keys that stay in a key store. What needs a [StoredPrivateKey] goes to that key's store;
 * everything else, ephemeral keys and keys in memory included, is [software]'s:
 *
 * ```
 * val crypto = KeyStoreCryptoBackend(DefaultCryptoBackend())
 * val own = LocalCredential.signature(credential, identifier, storedKey)
 * ```
 *
 * One backend serves keys of several stores and keys in memory at once, and has no state of its own.
 *
 * **What it says it can do** is what [software] can, on [software]'s word: asking never touches a store, where a probe
 * could leave a key behind or ask for a fingerprint. Whether a store uses a certain key for a certain algorithm shows when
 * it is asked to, with a [StoredKeyException] if not. For [sign] to be any use, [software] must know the algorithm as
 * well: the signatures of peers are verified there.
 *
 * Around other decorators this one goes outermost, as in
 * `KeyStoreCryptoBackend(PostQuantumCryptoBackend(DefaultCryptoBackend()))`.
 *
 * @param software the backend for everything that is not done with a [StoredPrivateKey].
 */
public class KeyStoreCryptoBackend(private val software: CryptoBackend) : CryptoBackend by software {
    /**
     * As [CryptoBackend.sign], in the store of [privateKey] if it is a [StoredPrivateKey].
     *
     * @throws StoredKeyException when the store does not sign, or what it returns cannot be a signature of [algorithm].
     */
    override suspend fun sign(algorithm: SignatureAlgorithm, privateKey: PrivateKey, data: ByteArray): ByteArray {
        if (privateKey !is StoredPrivateKey) return software.sign(algorithm, privateKey, data)
        require(privateKey.type == algorithm.keyType) {
            "$algorithm needs a ${algorithm.keyType} key, got ${privateKey.type}"
        }
        val signature = privateKey.sign(algorithm, data)
        if (signature.size != algorithm.signatureLength) {
            throw StoredKeyException(
                "A signature of $algorithm has ${algorithm.signatureLength} bytes; $privateKey returned ${signature.size}",
            )
        }
        return signature
    }

    /**
     * As [CryptoBackend.keyAgreement], in the store of [privateKey] if it is a [StoredPrivateKey]. The peer's key is checked
     * here, before the store sees it, since stores differ in what they refuse: a point that is not on its curve would give a
     * static key away piece by piece (SEC 1 v2 §3.2.2.1).
     *
     * @throws IllegalArgumentException for a peer's key that is none, or that has a low order (RFC 7748 §6.1, §6.2).
     * @throws StoredKeyException when the store does not agree, or what it returns cannot be a secret of this curve.
     */
    override suspend fun keyAgreement(privateKey: PrivateKey, peerPublicKey: ByteArray): ByteArray {
        if (privateKey !is StoredPrivateKey) return software.keyAgreement(privateKey, peerPublicKey)
        val type = privateKey.type
        val curve = EcdhCurve.entries.firstOrNull { it.keyType == type }
        requireNotNull(curve) { "$type keys agree on no secret" }
        val peer = if (type == KeyType.P256 || type == KeyType.P384) {
            Sec1.uncompressed(type, peerPublicKey)
        } else {
            require(peerPublicKey.size == type.publicKeyLength) {
                "A $type public key has ${type.publicKeyLength} bytes, got ${peerPublicKey.size}"
            }
            peerPublicKey
        }
        val secret = privateKey.keyAgreement(peer)
        if (secret.size != curve.keyLength) {
            throw StoredKeyException(
                "A secret of ${curve.name} has ${curve.keyLength} bytes; $privateKey returned ${secret.size}",
            )
        }
        require(secret.fold(0) { bits, byte -> bits or byte.toInt() } != 0) { "The $type public key has a low order" }
        return secret
    }
}
