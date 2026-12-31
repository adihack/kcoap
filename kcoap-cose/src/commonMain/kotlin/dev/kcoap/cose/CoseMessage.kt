package dev.kcoap.cose

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborNull
import dev.kcoap.cbor.CborStrictness
import dev.kcoap.cbor.CborTag
import dev.kcoap.cbor.CborValue
import dev.kcoap.cbor.CborWriter
import dev.kcoap.cbor.asArray
import dev.kcoap.cbor.asBytes
import dev.kcoap.cbor.asMap
import dev.kcoap.cose.CoseException.Reason

/**
 * What the messages of COSE for one signer or recipient have in common (RFC 9052 §4.2, §5.2, §6.2): an array of the two
 * header buckets, the content, and for COSE_Sign1 and COSE_Mac0 the signature or tag over them.
 *
 * @property content null when it travels on its own ("detached").
 * @property authenticator the signature or tag; null for COSE_Encrypt0, whose ciphertext has it at its end.
 */
internal class CoseMessage(val headers: CoseHeaders, val content: ByteArray?, val authenticator: ByteArray?) {
    fun encode(tag: Long?): ByteArray {
        val writer = CborWriter()
        tag?.let(writer::writeTag)
        writer.writeArrayHeader(if (authenticator == null) 3 else 4)
            .writeBytes(headers.encodeProtected())
            .write(headers.unprotected)
        if (content == null) writer.writeNull() else writer.writeBytes(content)
        authenticator?.let(writer::writeBytes)
        return writer.toByteArray()
    }

    /** The content that the signature or tag is over: that of the message, or the [detached] one the caller has. */
    fun contentOr(detached: ByteArray?): ByteArray = when {
        content != null && detached != null ->
            throw CoseException(Reason.CONTENT, "The message has a payload, and a detached one was given too")
        else -> content ?: detached
            ?: throw CoseException(Reason.CONTENT, "The payload is detached, and none was given")
    }

    companion object {
        /** Far more items than a header has, and few enough that decoding hostile input costs little. */
        const val MAX_ITEMS = 1024

        /**
         * Decodes the message called [name], untagged or with [tag], whose array has [size] items. The encoding is
         * strict ([CborStrictness.STRICT]), so encoding the message again gives the same bytes; RFC 9052 §9 forbids to
         * process a repeated label.
         */
        fun decode(bytes: ByteArray, name: String, tag: Long?, size: Int): CoseMessage {
            val item = Cbor.decode(bytes, CborStrictness.STRICT, MAX_ITEMS)
            if (item is CborTag && item.tag != tag) throw CborException("Tag ${item.tag} is not that of a $name")
            val parts = (if (item is CborTag) item.value else item).asArray().items
            if (parts.size != size) throw CborException("A $name has $size items, not ${parts.size}")
            val headers = CoseHeaders.decode(parts[0].asBytes(), parts[1].asMap())
            return CoseMessage(headers, bytesOrNull(parts[2]), parts.getOrNull(3)?.asBytes())
        }

        private fun bytesOrNull(value: CborValue): ByteArray? = if (value == CborNull) null else value.asBytes()
    }
}
