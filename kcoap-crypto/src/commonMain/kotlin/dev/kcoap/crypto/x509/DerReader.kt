package dev.kcoap.crypto.x509

import dev.kcoap.common.toHex

/**
 * A reader for DER (ITU-T X.690), enough for an X.509 certificate, a SubjectPublicKeyInfo and an ECDSA signature.
 * Single-byte tags and definite, minimal lengths only, as DER requires (X.690 §10.1). Every failure is a
 * [CertificateFormatException].
 *
 * It takes DER and not BER: a value that has two encodings could be read one way here and another way by whoever
 * issued or checked the certificate, so a second encoding of anything is malformed.
 */
internal class DerReader(private val data: ByteArray, private var position: Int = 0, private val end: Int = data.size) {

    /** One TLV: its [tag], and the bounds of its header and content in [data]. */
    class Element(
        val tag: Int,
        private val data: ByteArray,
        private val headerStart: Int,
        private val start: Int,
        private val end: Int,
    ) {
        fun content(): ByteArray = data.copyOfRange(start, end)

        /** The whole TLV as it stands in the input: what a signature covers and what names are compared by. */
        fun encoded(): ByteArray = data.copyOfRange(headerStart, end)

        /** A reader over the content, for constructed types such as SEQUENCE. */
        fun reader(): DerReader = DerReader(data, start, end)
    }

    val isAtEnd: Boolean get() = position >= end

    fun peekTag(): Int {
        ensure(position < end) { "Unexpected end of DER data" }
        return data[position].toInt() and 0xFF
    }

    fun read(): Element {
        val headerStart = position
        val tag = peekTag()
        ensure(tag and 0x1F != 0x1F) { "Multi-byte DER tags are not supported" }
        position++
        val length = readLength()
        ensure(length <= end - position) { "DER length $length exceeds the input" }
        val element = Element(tag, data, headerStart, position, position + length)
        position += length
        return element
    }

    fun read(expectedTag: Int): Element {
        val element = read()
        ensure(element.tag == expectedTag) { "Expected DER tag $expectedTag, found ${element.tag}" }
        return element
    }

    /** The next element if it has [tag], for OPTIONAL and DEFAULT fields; null leaves the reader where it is. */
    fun readOptional(tag: Int): Element? = if (!isAtEnd && peekTag() == tag) read() else null

    /** Fails unless every byte was read. */
    fun expectEnd(what: String) {
        ensure(isAtEnd) { "Trailing bytes after $what" }
    }

    /**
     * An OBJECT IDENTIFIER as the hex of its content, which is how this package compares them. Every arc is minimal
     * and complete (X.690 §8.19.2), so an identifier has one such form.
     */
    fun readObjectIdentifier(): String {
        val content = read(OBJECT_IDENTIFIER).content()
        checkObjectIdentifier(content)
        return content.toHex()
    }

    /** The content of an INTEGER, two's complement and minimal (X.690 §8.3.2). */
    fun readInteger(): ByteArray {
        val content = read(INTEGER).content()
        ensure(content.isNotEmpty()) { "Empty DER INTEGER" }
        if (content.size > 1) {
            val redundant = if (content[1] >= 0) 0 else -1
            ensure(content[0].toInt() != redundant) { "Non-minimal DER INTEGER" }
        }
        return content
    }

    /**
     * A `BOOLEAN DEFAULT FALSE`: false when the field is absent, and otherwise TRUE as the one byte FF (X.690 §11.1).
     * DER leaves a default value out (§11.5), so an encoded FALSE is malformed.
     */
    fun readFlag(): Boolean {
        val content = readOptional(BOOLEAN)?.content() ?: return false
        ensure(content.size == 1 && content[0] == TRUE) { "Malformed DER BOOLEAN" }
        return true
    }

    /** The bytes of a BIT STRING that holds whole bytes, such as a key or a signature. */
    fun readBytesOfBitString(what: String): ByteArray {
        val content = read(BIT_STRING).content()
        ensure(content.isNotEmpty() && content[0].toInt() == 0) { "The $what must be whole bytes" }
        return content.copyOfRange(1, content.size)
    }

    /** X.690 §8.1.3 with the DER restrictions of §10.1: definite, minimal length encodings. */
    private fun readLength(): Int {
        ensure(position < end) { "Unexpected end of DER data" }
        val first = data[position++].toInt() and 0xFF
        if (first < 0x80) return first
        val count = first and 0x7F
        ensure(count in 1..3) { "Unsupported DER length encoding" }
        ensure(end - position >= count) { "Unexpected end of DER data" }
        var length = 0
        repeat(count) { length = (length shl 8) or (data[position++].toInt() and 0xFF) }
        ensure(length >= 0x80 && length ushr (8 * (count - 1)) != 0) { "Non-minimal DER length" }
        return length
    }

    companion object {
        const val BOOLEAN = 0x01
        const val INTEGER = 0x02
        const val BIT_STRING = 0x03
        const val OCTET_STRING = 0x04
        const val OBJECT_IDENTIFIER = 0x06
        const val UTF8_STRING = 0x0C
        const val PRINTABLE_STRING = 0x13
        const val IA5_STRING = 0x16
        const val UTC_TIME = 0x17
        const val GENERALIZED_TIME = 0x18
        const val SEQUENCE = 0x30
        const val SET = 0x31

        /** Fails unless [content] is that of an OBJECT IDENTIFIER, also of one with an IMPLICIT tag. */
        fun checkObjectIdentifier(content: ByteArray) {
            ensure(content.isNotEmpty() && content.last() >= 0) { "Incomplete object identifier" }
            var startsArc = true
            for (byte in content) {
                ensure(!startsArc || byte != ARC_PADDING) { "Non-minimal object identifier" }
                startsArc = byte >= 0
            }
        }

        private const val TRUE: Byte = -1
        private const val ARC_PADDING: Byte = -128

        /** The tag of a primitive `[number]` field, such as an IMPLICIT string. */
        fun contextPrimitive(number: Int): Int = 0x80 or number

        /** The tag of a constructed `[number]` field, such as an EXPLICIT one. */
        fun contextConstructed(number: Int): Int = 0xA0 or number
    }
}

/** Like [require], with the exception of this package. */
internal inline fun ensure(condition: Boolean, message: () -> String) {
    if (!condition) throw CertificateFormatException(message())
}
