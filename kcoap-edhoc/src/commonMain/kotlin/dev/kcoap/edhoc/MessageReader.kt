package dev.kcoap.edhoc

import dev.kcoap.cbor.CborException
import dev.kcoap.cbor.CborReader
import dev.kcoap.cbor.CborStrictness
import dev.kcoap.cbor.CborType
import dev.kcoap.cbor.CborValue

/**
 * Reads an EDHOC message or plaintext as a CBOR sequence, one data item at a time.
 *
 * RFC 9528 §3.1 defines EDHOC messages as deterministically encoded CBOR, and §9.8 recommends aborting on
 * anything else. [CborStrictness.STRICT] refuses what a sender has no reason to send: the non-shortest
 * encodings of RFC 9529 §4.3.1, and maps with the same label twice, which RFC 9052 §9 forbids to process;
 * indefinite lengths (§4.3.2) are refused in every mode. It does not ask for sorted map keys
 * ([CborStrictness.DETERMINISTIC]): the credentials of RFC 9529 §3 have their labels in another order, and
 * EDHOC authenticates ID_CRED_x and CRED_x as they were sent.
 *
 * Messages arrive before the peer is authenticated, so [MAX_ITEMS] bounds what one can make this side build.
 *
 * Every failure is an [EdhocException] naming [what] was malformed. The peer is told no more than that when the
 * CBOR itself is at fault; [EdhocException.message] has the reason for this side's logs.
 */
internal class MessageReader(bytes: ByteArray, private val what: String) {
    private val reader = CborReader(bytes, strictness = CborStrictness.STRICT, maxItems = MAX_ITEMS)

    val isAtEnd: Boolean get() = reader.isAtEnd

    /** The next item as received. */
    fun readEncoded(): ByteArray = parse { reader.readEncodedItem() }

    /** The next item, decoded. */
    fun readValue(): CborValue = parse { reader.readValue() }

    /** The next item, which must be an integer in the Int range. */
    fun readInt(): Int {
        val type = peekType()
        if (type != null && type != CborType.UNSIGNED && type != CborType.NEGATIVE) {
            throw malformed("expected an integer")
        }
        val value = parse { reader.readInt() }
        if (value !in Int.MIN_VALUE..Int.MAX_VALUE) throw malformed("integer out of range")
        return value.toInt()
    }

    fun readBytes(): ByteArray {
        val type = peekType()
        if (type != null && type != CborType.BYTES) throw malformed("expected a byte string")
        return parse { reader.readBytes() }
    }

    /** The major type of the next item, or null at the end. */
    fun peekType(): CborType? = if (reader.isAtEnd) null else parse { reader.peekType() }

    fun expectEnd() {
        if (!reader.isAtEnd) throw malformed("${reader.remaining} unexpected trailing bytes")
    }

    fun malformed(reason: String): EdhocException = EdhocException.malformed("$what: $reason")

    private inline fun <T> parse(block: () -> T): T = try {
        block()
    } catch (e: CborException) {
        throw EdhocException(EdhocError.unspecified("Malformed $what"), "Malformed $what: ${e.message}", e)
    }

    companion object {
        /**
         * The most data items in one message or plaintext. What RFC 9528 describes has a few dozen: suites, a header
         * map with a claims set or a certificate chain, and EAD items. Padding of any length takes two (§3.8.1).
         */
        const val MAX_ITEMS = 1024

        /**
         * Whether [bytes] starts with an integer, which in reply to message_1, message_2 or message_3 means
         * an error message: message_2, message_3 and message_4 start with a byte string (RFC 9528 §5).
         */
        fun startsWithInteger(bytes: ByteArray): Boolean {
            if (bytes.isEmpty()) return false
            val majorType = (bytes[0].toInt() and 0xFF) ushr 5
            return majorType == 0 || majorType == 1
        }
    }
}
