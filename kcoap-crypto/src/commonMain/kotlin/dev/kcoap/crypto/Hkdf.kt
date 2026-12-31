package dev.kcoap.crypto

import dev.kcoap.common.wipe

/**
 * HKDF (RFC 5869) built on [CryptoBackend.hmac].
 *
 * Extract and Expand are exposed separately: OSCORE (RFC 8613 §3.2.1) uses both, while EDHOC_KDF
 * (RFC 9528 §4.1.2) calls Expand directly on PRKs that come from its own Extract steps.
 *
 * The caller owns what the members return and wipes it when done. The blocks and the PRK in between hold the same
 * secrets, so they are wiped here, as far as a garbage-collected runtime allows.
 */
public class Hkdf(private val crypto: CryptoBackend, public val algorithm: HashAlgorithm) {

    /** HKDF-Extract. An empty salt means a string of HashLen zero bytes (RFC 5869 §2.2). */
    public suspend fun extract(salt: ByteArray, ikm: ByteArray): ByteArray {
        val effectiveSalt = if (salt.isEmpty()) ByteArray(algorithm.outputLength) else salt
        return crypto.hmac(algorithm, effectiveSalt, ikm)
    }

    /** HKDF-Expand to [length] bytes, at most 255 * HashLen. */
    public suspend fun expand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        val hashLength = algorithm.outputLength
        require(length in 0..255 * hashLength) { "HKDF-Expand length $length exceeds 255 * $hashLength" }
        val okm = ByteArray(length)
        var previous = ByteArray(0)
        var offset = 0
        var counter = 1
        try {
            while (offset < length) {
                previous = nextBlock(prk, previous, info, counter)
                val chunk = minOf(hashLength, length - offset)
                previous.copyInto(okm, destinationOffset = offset, endIndex = chunk)
                offset += chunk
                counter++
            }
            return okm
        } catch (e: Throwable) {
            okm.wipe()
            throw e
        } finally {
            previous.wipe()
        }
    }

    /** T(n) = HMAC(PRK, T(n-1) | info | n) (RFC 5869 §2.3), after which [previous], T(n-1), is wiped. */
    private suspend fun nextBlock(prk: ByteArray, previous: ByteArray, info: ByteArray, counter: Int): ByteArray {
        // One array, since each "+" would leave another copy of T(n-1).
        val input = ByteArray(previous.size + info.size + 1)
        previous.copyInto(input)
        info.copyInto(input, destinationOffset = previous.size)
        input[input.lastIndex] = counter.toByte()
        try {
            return crypto.hmac(algorithm, prk, input)
        } finally {
            input.wipe()
            previous.wipe()
        }
    }

    /** HKDF-Extract and HKDF-Expand in one step, to [length] bytes. */
    public suspend fun derive(salt: ByteArray, ikm: ByteArray, info: ByteArray, length: Int): ByteArray {
        val prk = extract(salt, ikm)
        try {
            return expand(prk, info, length)
        } finally {
            prk.wipe()
        }
    }
}
