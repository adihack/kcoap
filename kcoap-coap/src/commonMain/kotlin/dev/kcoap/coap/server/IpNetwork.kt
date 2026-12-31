package dev.kcoap.coap.server

import dev.kcoap.transport.IpLiteral

/**
 * The addresses that share the first [prefix] bits of [address], which has 4 or 16 bytes (RFC 4632 §3.1, RFC 4291
 * §2.3).
 */
internal class IpNetwork private constructor(private val address: ByteArray, private val prefix: Int) {
    operator fun contains(other: ByteArray): Boolean = other.size == address.size && other.hasPrefixOf(address, prefix)

    /**
     * Whether [other] names the network itself or, for IPv4, everybody in it (RFC 1122 §3.2.1.3), and so no one host.
     */
    fun isItselfOrBroadcast(other: ByteArray): Boolean {
        // RFC 3021: a /31 has two hosts and nothing else. IPv6 has the anycast address of its routers (RFC 4291
        // §2.6.1).
        val hostBits = address.size * 8 - prefix
        if (hostBits < 2 || other !in this) return false
        return other.hasHostBits(ones = false) || (address.size == 4 && other.hasHostBits(ones = true))
    }

    private fun ByteArray.hasHostBits(ones: Boolean): Boolean = (prefix until size * 8).all { bit(it) == ones }

    override fun toString(): String = "${IpLiteral.format(address)}/$prefix"

    companion object {
        /**
         * The network that [text] names: an address and the length of its prefix, `10.20.0.0/16`, or one address alone.
         * Null when it is neither, or has bits after the prefix, which is mostly a mistake in one of the two.
         */
        fun parseOrNull(text: String): IpNetwork? {
            val address = IpLiteral.parse(text.substringBefore('/'))?.withoutMapping() ?: return null
            val bits = address.size * 8
            val length = text.substringAfter('/', bits.toString())
            if (length.isEmpty() || length.length > 3 || !length.all { it in '0'..'9' }) return null
            val prefix = length.toInt()
            if (prefix > bits || (prefix until bits).any { address.bit(it) }) return null
            return IpNetwork(address, prefix)
        }

        /** A network that is known to be written well. */
        fun of(text: String): IpNetwork = checkNotNull(parseOrNull(text)) { "Not a network: $text" }

        private fun ByteArray.bit(index: Int): Boolean = (this[index / 8].toInt() ushr (7 - index % 8)) and 1 == 1

        private fun ByteArray.hasPrefixOf(other: ByteArray, length: Int): Boolean =
            (0 until length).all { bit(it) == other.bit(it) }
    }
}

/** This address as IPv4 when it is an IPv4-mapped IPv6 one (RFC 4291 §2.5.5.2), as [IpLiteral.format] writes it. */
internal fun ByteArray.withoutMapping(): ByteArray = checkNotNull(IpLiteral.parse(IpLiteral.format(this)))
