package dev.kcoap.coap.server

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.stack.PlatformCsprng

/**
 * The ETags of a server's representations (RFC 7252 §5.10.6): derives one where the handler sets none, and validates
 * the ones clients name (§5.10.6.2).
 *
 * A derived ETag is a SipHash-2-4 of the representation under a random key of this server, [k0] and [k1]. It decides
 * whether a client keeps what it has, and whoever can write a part of a representation, such as an entry of a resource
 * directory, could make a changed one hash to the ETag of the old one if the hash had no secret.
 */
internal class EntityTags(private val k0: Long, private val k1: Long) {
    /** The ETag of [payload] in [contentFormat], which is a part of the representation (RFC 7252 §5.10.3). */
    fun of(payload: ByteArray, contentFormat: Int?): ByteArray {
        val hash = sipHash24(k0, k1, prefix = (contentFormat ?: -1).toLong(), payload)
        return ByteArray(Long.SIZE_BYTES) { (hash ushr (it * Byte.SIZE_BITS)).toByte() }
    }

    /**
     * [response] to [request], or 2.03 Valid in its place when the client named its ETag, so it already has the
     * representation (RFC 7252 §5.9.1.3, §5.10.6.2): for a GET or FETCH (RFC 8132 §2.3.2) that is answered 2.05. The 2.03 has
     * the options of the 2.05, Max-Age among them, except those that describe the body it leaves out. A 2.05 without an
     * ETag is compared by its derived one, and gets that when it differs, so that the client can name it next time.
     *
     * A request for a later block wants that block, whatever ETag it names. A handler's own 2.03 and every other code pass
     * unchanged, and so does a response with several ETags, which §5.10.6.1 does not allow.
     */
    fun validated(request: CoapMessage, response: CoapResponse): CoapResponse {
        if (response.code != CoapCode.CONTENT || request.code != CoapCode.GET && request.code != CoapCode.FETCH) return response
        val named = request.options.etags
        if (named.isEmpty() || (request.options.block2?.number ?: 0) > 0) return response
        val own = response.options.etags
        if (own.size > 1) return response
        val current = own.singleOrNull() ?: of(response.payload, response.contentFormat)
        val tagged = if (own.isEmpty()) response.withOptions { etag(current) } else response
        if (named.none { it.contentEquals(current) }) return tagged
        val options = tagged.options.toBuilder().remove(CoapOptions.CONTENT_FORMAT.number).remove(CoapOptions.SIZE2.number).build()
        return CoapResponse(CoapCode.VALID, options)
    }

    companion object {
        /** ETags under a key of their own. */
        fun random(): EntityTags = EntityTags(PlatformCsprng.nextLong(), PlatformCsprng.nextLong())
    }
}

/**
 * SipHash-2-4 (Aumasson and Bernstein, 2012) under the key [k0], [k1] of [prefix], as 8 bytes with the least significant
 * one first, followed by [data]. A keyed hash of 64 bits, for tags that must not be predictable without the key; not for
 * authentication. Here since kcoap-coap depends on no crypto module (ADR 0015).
 */
internal fun sipHash24(k0: Long, k1: Long, prefix: Long, data: ByteArray): Long {
    val state = SipState(k0, k1)
    state.absorb(prefix)
    val whole = data.size / Long.SIZE_BYTES * Long.SIZE_BYTES
    for (offset in 0 until whole step Long.SIZE_BYTES) state.absorb(littleEndian(data, offset, Long.SIZE_BYTES))
    // The last word has the bytes that are left and, at the top, the length of the whole input modulo 256.
    val length = (data.size + Long.SIZE_BYTES).toLong() shl (Long.SIZE_BITS - Byte.SIZE_BITS)
    state.absorb(littleEndian(data, whole, data.size - whole) or length)
    return state.finish()
}

private fun littleEndian(data: ByteArray, offset: Int, count: Int): Long {
    var word = 0L
    for (i in 0 until count) word = word or ((data[offset + i].toLong() and 0xFF) shl (i * Byte.SIZE_BITS))
    return word
}

private class SipState(k0: Long, k1: Long) {
    private var v0 = k0 xor 0x736f6d6570736575
    private var v1 = k1 xor 0x646f72616e646f6d
    private var v2 = k0 xor 0x6c7967656e657261
    private var v3 = k1 xor 0x7465646279746573

    fun absorb(word: Long) {
        v3 = v3 xor word
        repeat(2) { round() }
        v0 = v0 xor word
    }

    fun finish(): Long {
        v2 = v2 xor 0xFF
        repeat(4) { round() }
        return v0 xor v1 xor v2 xor v3
    }

    private fun round() {
        v0 += v1
        v2 += v3
        v1 = v1.rotateLeft(13) xor v0
        v3 = v3.rotateLeft(16) xor v2
        v0 = v0.rotateLeft(32)
        v2 += v1
        v0 += v3
        v1 = v1.rotateLeft(17) xor v2
        v3 = v3.rotateLeft(21) xor v0
        v2 = v2.rotateLeft(32)
    }
}
