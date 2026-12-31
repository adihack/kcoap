package dev.kcoap.crypto

import dev.kcoap.common.hexToBytes
import dev.kcoap.common.wipe

/**
 * What [CryptoBackend.importKeyPair] checks without any cryptography, so that every backend that inherits the default
 * refuses the same keys: a key that is truncated, swapped or damaged fails where it is configured, and not later as a
 * handshake that the peer rejects.
 */
internal object KeyImport {
    // The orders n of the base points: SEC 2 v2 §2.4.2 and §2.5.1.
    private val p256Order = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551".hexToBytes()
    private val p384Order =
        ("ffffffffffffffffffffffffffffffffffffffffffffffff" + "c7634d81f4372ddf581a0db248b0a77aecec196accc52973").hexToBytes()

    /** @throws IllegalArgumentException when [publicKey] has another length, or is no point of the curve. */
    fun checkPublicKey(type: KeyType, publicKey: ByteArray) {
        require(publicKey.size == type.publicKeyLength) {
            "$type public key must be ${type.publicKeyLength} bytes, got ${publicKey.size}"
        }
        if (type == KeyType.P256 || type == KeyType.P384) Sec1.uncompressed(type, publicKey)
    }

    /**
     * A copy of [privateKey] in the encoding of [type], which the caller wipes.
     *
     * @throws IllegalArgumentException when the length is wrong, or a P-256 or P-384 scalar is not in `1..n-1`
     *   (SEC 1 v2 §3.2.1).
     */
    fun privateKeyOf(type: KeyType, privateKey: ByteArray): ByteArray = when (type) {
        KeyType.P256 -> scalar(type, privateKey, p256Order)
        KeyType.P384 -> scalar(type, privateKey, p384Order)
        KeyType.X25519, KeyType.X448, KeyType.ED25519 -> {
            // RFC 7748 §5 and RFC 8032 §5.1.5: the private key is as long as the public one.
            require(privateKey.size == type.publicKeyLength) {
                "$type private key must be ${type.publicKeyLength} bytes, got ${privateKey.size}"
            }
            privateKey.copyOf()
        }

        else -> {
            require(privateKey.size == type.seedLength || privateKey.size == type.expandedPrivateKeyLength) {
                "$type private key must be ${type.seedLength} (seed) or ${type.expandedPrivateKeyLength} (expanded) " +
                    "bytes, got ${privateKey.size}"
            }
            privateKey.copyOf()
        }
    }

    /** [privateKey] as a number of the length of [order]: some tools write it without its leading zeros. */
    private fun scalar(type: KeyType, privateKey: ByteArray, order: ByteArray): ByteArray {
        require(privateKey.size in 1..order.size) {
            "$type private key must be ${order.size} bytes, got ${privateKey.size}"
        }
        val scalar = ByteArray(order.size)
        privateKey.copyInto(scalar, destinationOffset = order.size - privateKey.size)
        if (!isInRange(scalar, order)) {
            scalar.wipe()
            throw IllegalArgumentException("The $type private key is zero, or not below the order of the curve")
        }
        return scalar
    }

    /** Whether `0 < scalar < order`, by a subtraction that takes the same steps for every scalar. */
    private fun isInRange(scalar: ByteArray, order: ByteArray): Boolean {
        var borrow = 0
        var bits = 0
        for (i in order.indices.reversed()) {
            val digit = scalar[i].toInt() and 0xFF
            bits = bits or digit
            borrow = ((digit - (order[i].toInt() and 0xFF) - borrow) ushr 31) and 1
        }
        return borrow == 1 && bits != 0
    }
}
