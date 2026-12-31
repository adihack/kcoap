package dev.kcoap.crypto

import dev.kcoap.common.InternalKcoapApi
import dev.kcoap.common.hexToBytes
import kotlin.experimental.and

/**
 * Whether [publicKey], an Ed25519 key of [KeyType.ED25519], is a point of low order (1, 2, 4 or 8). Nobody has a
 * private key for one, and yet signatures verify under it that anybody can write (RFC 8032 §5.1.7): under the identity,
 * `01` and zeros, the same signature for every message. So a peer that proves it has such a key proves nothing.
 *
 * RFC 8032 has no rule for them, and platforms accept them. No key generation makes one.
 */
@InternalKcoapApi
public fun isEd25519KeyOfLowOrder(publicKey: ByteArray): Boolean {
    val y = publicKey.copyOf()
    if (y.isEmpty()) return false
    y[y.lastIndex] = y.last() and 0x7f // the sign of x, which both points with this y have an order for
    return LOW_ORDER.any { it.contentEquals(y) }
}

/** The y-coordinates of these points, little-endian, also where they are not reduced modulo p = 2^255 - 19. */
private val LOW_ORDER: List<ByteArray> = listOf(
    "0100000000000000000000000000000000000000000000000000000000000000", // the identity
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // the same, p + 1
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2, p - 1
    "0000000000000000000000000000000000000000000000000000000000000000", // order 4
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // the same, p
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
).map(String::hexToBytes)
