package dev.kcoap.crypto.x509

import dev.kcoap.common.ByteArrayBuilder
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex

/**
 * A purpose the extendedKeyUsage extension of a certificate can name (RFC 5280 §4.2.1.12). It is an object identifier,
 * so an application's own purposes work like the registered ones: `KeyPurpose.of("1.3.6.1.4.1.32473.1")`.
 */
public class KeyPurpose internal constructor(private val oid: String) {
    override fun equals(other: Any?): Boolean = other is KeyPurpose && oid == other.oid

    override fun hashCode(): Int = oid.hashCode()

    /** The object identifier in dotted form, or in hex when an arc of it is beyond 64 bits. */
    override fun toString(): String = dotted(oid.hexToBytes()) ?: "OID $oid"

    public companion object {
        /** id-kp-serverAuth: the peer is a TLS or DTLS server. */
        public val SERVER_AUTH: KeyPurpose = of("1.3.6.1.5.5.7.3.1")

        /** id-kp-clientAuth: the peer is a TLS or DTLS client. */
        public val CLIENT_AUTH: KeyPurpose = of("1.3.6.1.5.5.7.3.2")

        /** anyExtendedKeyUsage: the certificate names purposes, and allows every other one as well. */
        public val ANY: KeyPurpose = of("2.5.29.37.0")

        /**
         * The purpose with the object identifier [oid], such as `1.3.6.1.5.5.7.3.2`.
         *
         * @throws IllegalArgumentException when [oid] is not one.
         */
        public fun of(oid: String): KeyPurpose {
            val arcs = oid.split('.').map { arc ->
                val isCanonical = arc.isNotEmpty() && arc.all { it in '0'..'9' } && (arc == "0" || arc[0] != '0')
                requireNotNull(arc.toULongOrNull().takeIf { isCanonical }) { "Not an object identifier: $oid" }
            }
            require(arcs.size >= 2 && arcs[0] <= 2u && (arcs[0] == 2uL || arcs[1] < 40u)) {
                "Not an object identifier: $oid"
            }
            require(arcs[1] <= ULong.MAX_VALUE - 80u) { "The object identifier $oid is too large" }
            val content = ByteArrayBuilder()
            appendArc(content, arcs[0] * 40u + arcs[1])
            arcs.drop(2).forEach { appendArc(content, it) }
            return KeyPurpose(content.toByteArray().toHex())
        }

        /** [arc] in base 128, the high bit set on every byte but the last (X.690 §8.19.2). */
        private fun appendArc(content: ByteArrayBuilder, arc: ULong) {
            val septets = generateSequence(arc) { it shr 7 }.takeWhile { it != 0uL }.map { (it and 0x7Fu).toInt() }
                .toList().ifEmpty { listOf(0) }
            for (i in septets.indices.reversed()) {
                content.append(if (i == 0) septets[i] else septets[i] or 0x80)
            }
        }

        private fun dotted(content: ByteArray): String? {
            val arcs = mutableListOf<ULong>()
            var arc = 0uL
            for (byte in content) {
                if (arc > (ULong.MAX_VALUE shr 7)) return null
                arc = (arc shl 7) or (byte.toInt() and 0x7F).toULong()
                if (byte >= 0) {
                    arcs += arc
                    arc = 0u
                }
            }
            // The first two arcs share one number (X.690 §8.19.4).
            val first = minOf(arcs[0] / 40u, 2uL)
            return (listOf(first, arcs[0] - first * 40u) + arcs.drop(1)).joinToString(".")
        }
    }
}
