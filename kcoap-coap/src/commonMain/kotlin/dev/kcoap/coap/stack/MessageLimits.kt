package dev.kcoap.coap.stack

import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.codec.MessageCodec

/**
 * What one message to a peer may be, as its [PeerLink] reports it: at most [maxMessageSize] bytes in
 * [codec]'s framing. That is the transport's datagram size on a [DatagramLink] (RFC 7252 §4.6), the peer's
 * Max-Message-Size on a [ConnectionLink] (RFC 8323 §5.3.1). Block sizes follow it, so they are chosen the
 * same way on every transport.
 */
internal class MessageLimits(
    val maxMessageSize: Int,
    private val codec: MessageCodec,
    /** RFC 8323 §6: both CSMs indicated BERT, so one message may carry several 1024-byte blocks. */
    val allowsBert: Boolean,
    /**
     * Whether messages go in a stream framing (RFC 8323 §3.2, §4.2), whose length field can grow, and where
     * SZX 7 means BERT; on datagrams it is reserved (RFC 7959 §2.2).
     */
    val isReliable: Boolean,
) {
    /** The encoded size of [message]. */
    fun size(message: CoapMessage): Int = codec.encode(message).size

    /** Whether [message] fits with [reserve] bytes to spare for message security. */
    fun fits(message: CoapMessage, reserve: Int): Boolean = size(message) + reserve <= ceiling(reserve)

    /**
     * Payload bytes that fit next to [header] (its payload is ignored) and [reserve]: the header, token,
     * options and payload marker come off, and on a stream the 4 bytes the length field can grow by.
     */
    fun payloadRoom(header: CoapMessage, reserve: Int): Int {
        val bare = size(header.toBuilder().apply { payload = ByteArray(0) }.build())
        return ceiling(reserve) - reserve - bare - 1 - (if (isReliable) LENGTH_GROWTH else 0)
    }

    /**
     * How large a message may get. One that message security protects, which has a [reserve], stays below 64 KiB
     * even where the peer takes more: AES-CCM-16-64-128, the default AEAD of OSCORE (RFC 8613 §3.2), protects at most
     * 65535 bytes at once (RFC 3610 §2), and they are never more than the bytes of the message they come from. An
     * algorithm without that limit pays for the flat rule with a few more blocks.
     */
    private fun ceiling(reserve: Int): Int = if (reserve > 0) minOf(maxMessageSize, MAX_PROTECTED_SIZE) else maxMessageSize

    override fun toString(): String = "MessageLimits(maxMessageSize=$maxMessageSize, bert=$allowsBert)"

    private companion object {
        /** RFC 8323 §3.2: the extended length takes at most 4 bytes. */
        const val LENGTH_GROWTH = 4

        /** RFC 3610 §2 with L = 2, as in every AES-CCM-16-* of RFC 9053 §4.2. */
        const val MAX_PROTECTED_SIZE = 65_535
    }
}
