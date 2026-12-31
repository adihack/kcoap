package dev.kcoap.cbor

import dev.kcoap.common.KcoapException

/**
 * Thrown for malformed or unsupported CBOR (RFC 8949), with the byte offset where reading stopped, and for COSE
 * structures that are not what RFC 9052 requires. A [KcoapException].
 *
 * Messages name types, lengths, offsets and at most an integer, such as an unknown curve. They never quote a string:
 * it is the peer's, may be large, and could forge a line in a log.
 */
public class CborException(message: String, public val offset: Int = -1) :
    KcoapException(if (offset >= 0) "$message (at byte $offset)" else message, null)

/** The eight CBOR major types (RFC 8949 §3.1). */
public enum class CborType { UNSIGNED, NEGATIVE, BYTES, TEXT, ARRAY, MAP, TAG, SIMPLE }

/**
 * Reads CBOR data items one at a time from [data], for protocol code that parses a fixed structure or a
 * CBOR sequence (RFC 8742), as EDHOC messages are:
 *
 * ```
 * val reader = CborReader(message1, strictness = CborStrictness.STRICT, maxItems = 1024)
 * val method = reader.readInt()
 * val suites = reader.readValue()
 * ```
 *
 * Accepted: definite-length items of every major type except floating point. Rejected with
 * [CborException]: indefinite lengths, floats, reserved encodings, integers outside the Long range,
 * invalid UTF-8, truncated input, and nesting deeper than [maxDepth].
 *
 * By default, encodings that are valid but not the shortest are accepted, and so are maps that repeat a key, so
 * peers with less strict encoders still interoperate; a [strictness] refuses them. Use [readEncodedItem] when the
 * exact received bytes matter, as they do for EDHOC transcript hashes.
 *
 * Input that is rejected costs no memory: an item is checked to its end, without building anything, before its first
 * value is made. The exception is a [strictness], which needs about 40 bytes for every key of a map while it compares
 * them. Input that is accepted costs up to about 50 bytes per byte once [readValue] turns it into values, for an array
 * of the smallest items. Give [maxItems], which bounds both, for input from a peer that is not authenticated yet.
 *
 * Not thread safe: a reader has a position.
 *
 * @param maxDepth how deep arrays, maps and tags may nest.
 * @param strictness what the encoding must keep to beyond being well-formed. Repeated and unsorted keys are found in
 *   maps read as a whole ([readValue], [readEncodedItem], [skip]); a caller that reads a map entry by entry after
 *   [readMapHeader] sees every key and checks them itself.
 * @param maxItems how many data items this reader reads in all. An array, a map or a tag counts as one, and so does
 *   every item in it.
 */
public class CborReader(
    private val data: ByteArray,
    start: Int = 0,
    private val end: Int = data.size,
    private val maxDepth: Int = 32,
    private val strictness: CborStrictness = CborStrictness.LENIENT,
    private val maxItems: Int = Int.MAX_VALUE,
) {
    init {
        require(start in 0..end && end <= data.size) { "Invalid range $start..$end of ${data.size} bytes" }
        require(maxItems > 0) { "maxItems must be positive: $maxItems" }
    }

    /** Offset of the next unread byte in [data]. */
    public var position: Int = start
        private set

    private var itemsRead = 0

    // The head read last (RFC 8949 §3). Fields rather than an object, because an object per head would cost 32 bytes
    // for every byte of an item that is only skipped. Reading a nested item overwrites them.
    private var major = 0
    private var additionalInfo = 0
    private var argument = 0uL

    public val isAtEnd: Boolean get() = position >= end

    public val remaining: Int get() = end - position

    /**
     * The major type of the next item, without consuming it.
     *
     * @throws CborException when there is none.
     */
    @Throws(KcoapException::class)
    public fun peekType(): CborType {
        ensureAvailable(1)
        return CborType.entries[(data[position].toInt() and 0xFF) ushr 5]
    }

    /** Whether the next item is `null`, without consuming it. */
    public fun peekIsNull(): Boolean = !isAtEnd && (data[position].toInt() and 0xFF) == CborWriter.SIMPLE_NULL

    /**
     * Reads an integer, one of major type 0 or 1.
     *
     * @throws CborException when something else is next, or it is malformed.
     */
    @Throws(KcoapException::class)
    public fun readInt(): Long {
        val start = position
        nextHead()
        return when (major) {
            CborWriter.MAJOR_UNSIGNED -> longArgument("Integer", start)
            CborWriter.MAJOR_NEGATIVE -> longArgument("Integer", start).inv()
            else -> throw expected("an integer", start)
        }
    }

    /**
     * Reads a byte string.
     *
     * @throws CborException when something else is next, or it is malformed.
     */
    @Throws(KcoapException::class)
    public fun readBytes(): ByteArray {
        val start = position
        nextHead()
        if (major != CborWriter.MAJOR_BYTES) throw expected("BYTES", start)
        return take(lengthOf(start))
    }

    /**
     * Reads a text string.
     *
     * @throws CborException when something else is next, or it is malformed.
     */
    @Throws(KcoapException::class)
    public fun readText(): String {
        val start = position
        nextHead()
        if (major != CborWriter.MAJOR_TEXT) throw expected("TEXT", start)
        return takeText(checkedText(start))
    }

    /**
     * Reads an array header and returns the number of items that follow.
     *
     * @throws CborException when something else is next, or it is malformed.
     */
    @Throws(KcoapException::class)
    public fun readArrayHeader(): Int {
        val start = position
        nextHead()
        if (major != CborWriter.MAJOR_ARRAY) throw expected("ARRAY", start)
        return countOf(start)
    }

    /**
     * Reads a map header and returns the number of key/value pairs that follow.
     *
     * @throws CborException when something else is next, or it is malformed.
     */
    @Throws(KcoapException::class)
    public fun readMapHeader(): Int {
        val start = position
        nextHead()
        if (major != CborWriter.MAJOR_MAP) throw expected("MAP", start)
        return countOf(start)
    }

    /**
     * Reads the number of a tag; the item that it is for follows.
     *
     * @throws CborException when something else is next, or it is malformed.
     */
    @Throws(KcoapException::class)
    public fun readTag(): Long {
        val start = position
        nextHead()
        if (major != CborWriter.MAJOR_TAG) throw expected("a tag", start)
        return longArgument("Tag", start)
    }

    /**
     * Reads `true` or `false`.
     *
     * @throws CborException when something else is next, or it is malformed.
     */
    @Throws(KcoapException::class)
    public fun readBool(): Boolean {
        val start = position
        nextHead()
        if (major != CborWriter.MAJOR_SIMPLE || additionalInfo !in FALSE..TRUE) throw expected("a boolean", start)
        return additionalInfo == TRUE
    }

    /**
     * Reads `null`.
     *
     * @throws CborException when something else is next, or it is malformed.
     */
    @Throws(KcoapException::class)
    public fun readNull() {
        val start = position
        nextHead()
        if (major != CborWriter.MAJOR_SIMPLE || additionalInfo != NULL) throw expected("null", start)
    }

    /**
     * Reads the next complete data item.
     *
     * @throws CborException when it is one that this reader rejects.
     */
    @Throws(KcoapException::class)
    public fun readValue(): CborValue {
        val start = position
        checkItem(depth = 0)
        position = start
        return build()
    }

    /**
     * The exact bytes of the next complete data item, as received.
     *
     * @throws CborException when it is one that this reader rejects.
     */
    @Throws(KcoapException::class)
    public fun readEncodedItem(): ByteArray {
        val start = position
        checkItem(depth = 0)
        return data.copyOfRange(start, position)
    }

    /**
     * Moves past the next complete data item, which must be one [readValue] accepts.
     *
     * @throws CborException when it is one that this reader rejects.
     */
    @Throws(KcoapException::class)
    public fun skip() {
        checkItem(depth = 0)
    }

    /**
     * Moves past the next item and everything in it, and makes sure that [build] can turn it into values: the one
     * place where complete items are checked. It allocates nothing for the item, except the ranges of its map keys
     * when [strictness] has them compared.
     */
    private fun checkItem(depth: Int) {
        if (depth > maxDepth) throw CborException("Nesting deeper than $maxDepth", position)
        val start = position
        nextHead()
        when (major) {
            CborWriter.MAJOR_UNSIGNED, CborWriter.MAJOR_NEGATIVE -> longArgument("Integer", start)
            CborWriter.MAJOR_BYTES -> position += lengthOf(start)
            CborWriter.MAJOR_TEXT -> position += checkedText(start)
            CborWriter.MAJOR_ARRAY -> repeat(countOf(start)) { checkItem(depth + 1) }
            CborWriter.MAJOR_MAP -> checkMap(countOf(start), depth + 1)
            CborWriter.MAJOR_TAG -> {
                longArgument("Tag", start)
                checkItem(depth + 1)
            }
            else -> {
                if (additionalInfo in 25..27) throw CborException("Floating-point values are not supported", start)
                // RFC 8949 §3.3: the one-byte extension must not encode values below 32.
                if (additionalInfo == 24 && argument < 32u) throw CborException("Invalid simple value encoding", start)
            }
        }
    }

    private fun checkMap(count: Int, depth: Int) {
        // One key can neither repeat another nor be out of order.
        val keys = if (strictness == CborStrictness.LENIENT || count < 2) null else mutableListOf<KeyRange>()
        repeat(count) {
            val start = position
            checkItem(depth)
            keys?.add(KeyRange(start, position))
            checkItem(depth)
        }
        if (keys != null) checkKeys(keys)
    }

    /**
     * Refuses a repeated key and, for [CborStrictness.DETERMINISTIC], keys that are not in order. Equal keys have equal
     * encodings here, since their heads are known to be the shortest; the one exception is a key that is itself a map,
     * in another order. Sorting, not hashing, finds them: a peer can choose integers with equal hash codes.
     */
    private fun checkKeys(keys: List<KeyRange>) {
        val sorted = keys.sortedWith { a, b -> compareEncodings(data, a.start, a.end, data, b.start, b.end) }
        for (i in 1 until sorted.size) {
            val previous = sorted[i - 1]
            val key = sorted[i]
            if (compareEncodings(data, previous.start, previous.end, data, key.start, key.end) == 0) {
                throw CborException("Map with the same key twice", key.start)
            }
        }
        if (strictness == CborStrictness.DETERMINISTIC) {
            for (i in keys.indices) {
                if (keys[i] !== sorted[i]) throw CborException("Map keys are not in bytewise order", keys[i].start)
            }
        }
    }

    /** Where the encoding of a map key is in [data]. */
    private class KeyRange(val start: Int, val end: Int)

    /** Builds the next item, which [checkItem] accepted: every count is the number of items that are there. */
    private fun build(): CborValue {
        readHead()
        val argument = argument
        return when (major) {
            CborWriter.MAJOR_UNSIGNED -> CborInt(argument.toLong())
            CborWriter.MAJOR_NEGATIVE -> CborInt(argument.toLong().inv())
            CborWriter.MAJOR_BYTES -> CborBytes(take(argument.toInt()))
            CborWriter.MAJOR_TEXT -> CborText(takeText(argument.toInt()))
            CborWriter.MAJOR_ARRAY -> CborArray(List(argument.toInt()) { build() })
            CborWriter.MAJOR_MAP -> CborMap(List(argument.toInt()) { build() to build() })
            CborWriter.MAJOR_TAG -> CborTag(argument.toLong(), build())
            else -> when (val value = argument.toInt()) {
                FALSE -> CborBool(false)
                TRUE -> CborBool(true)
                NULL -> CborNull
                UNDEFINED -> CborUndefined
                else -> CborSimple(value)
            }
        }
    }

    /** Reads the head of an item that has not been read before, so that it counts against [maxItems]. */
    private fun nextHead() {
        if (itemsRead == maxItems) throw CborException("More than $maxItems data items", position)
        itemsRead++
        readHead()
    }

    /** Reads an initial byte and its argument (RFC 8949 §3) into [major], [additionalInfo] and [argument]. */
    private fun readHead() {
        val start = position
        ensureAvailable(1)
        val initial = data[position++].toInt() and 0xFF
        major = initial ushr 5
        additionalInfo = initial and 0x1F
        argument = when (additionalInfo) {
            in 0..23 -> additionalInfo.toULong()
            24 -> readBigEndian(1, shortestFrom = 24u, start)
            25 -> readBigEndian(2, shortestFrom = 0x100u, start)
            26 -> readBigEndian(4, shortestFrom = 0x1_0000u, start)
            27 -> readBigEndian(8, shortestFrom = 0x1_0000_0000u, start)
            31 -> throw CborException("Indefinite-length items are not supported", start)
            else -> throw CborException("Reserved additional information $additionalInfo", start)
        }
    }

    /**
     * An argument in [count] bytes, the shortest encoding for values from [shortestFrom] on. In major type 7 the bytes
     * are a simple value or a float, which have rules of their own (RFC 8949 §3.3).
     */
    private fun readBigEndian(count: Int, shortestFrom: ULong, start: Int): ULong {
        ensureAvailable(count)
        var value = 0uL
        repeat(count) { value = (value shl 8) or (data[position++].toInt() and 0xFF).toULong() }
        if (strictness != CborStrictness.LENIENT && value < shortestFrom && major != CborWriter.MAJOR_SIMPLE) {
            throw CborException("Not the shortest encoding", start)
        }
        return value
    }

    private fun longArgument(what: String, start: Int): Long {
        if (argument > Long.MAX_VALUE.toULong()) throw CborException("$what exceeds the Long range", start)
        return argument.toLong()
    }

    /** A byte or text string length, which must fit the remaining input. */
    private fun lengthOf(start: Int): Int {
        if (argument > remaining.toULong()) throw CborException("Length $argument exceeds the input", start)
        return argument.toInt()
    }

    /** The length of a text string whose bytes, from [position] on, are there and are UTF-8. */
    private fun checkedText(start: Int): Int {
        val length = lengthOf(start)
        if (!isUtf8(data, position, position + length)) throw CborException("Text string is not valid UTF-8", start)
        return length
    }

    /** An item count; each item takes at least one byte, so a count beyond the remaining input cannot be right. */
    private fun countOf(start: Int): Int {
        if (argument > remaining.toULong()) throw CborException("Count $argument exceeds the input", start)
        return argument.toInt()
    }

    private fun take(count: Int): ByteArray {
        val bytes = data.copyOfRange(position, position + count)
        position += count
        return bytes
    }

    private fun takeText(length: Int): String {
        val text = data.decodeToString(position, position + length)
        position += length
        return text
    }

    /** The error for a head of another type; it names the type only, since the item is the peer's. */
    private fun expected(what: String, start: Int) =
        CborException("Expected $what, found ${CborType.entries[major]}", start)

    private fun ensureAvailable(count: Int) {
        if (remaining < count) throw CborException("Unexpected end of input", position)
    }

    private companion object {
        // Simple values (RFC 8949 §3.3, Table 4), which are the additional information of their initial bytes too.
        const val FALSE = 20
        const val TRUE = 21
        const val NULL = 22
        const val UNDEFINED = 23
    }
}
