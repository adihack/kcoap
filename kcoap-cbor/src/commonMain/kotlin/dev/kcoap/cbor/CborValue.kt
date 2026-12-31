package dev.kcoap.cbor

import dev.kcoap.common.KcoapException
import dev.kcoap.common.toHex

/**
 * A decoded CBOR data item (RFC 8949 §3). Values are immutable and compare by content.
 *
 * Floating-point values are not modelled: none of CoAP, OSCORE, EDHOC or COSE as used here carries
 * them, and rejecting them keeps encodings deterministic (docs/adr/0017-own-cbor.md).
 */
public sealed class CborValue {
    /** The preferred (deterministic) encoding of this value. Map entries keep their order. */
    public fun encode(): ByteArray = CborWriter().write(this).toByteArray()
}

/** Major types 0 and 1. The range is that of [Long]; larger CBOR integers are rejected on decode. */
public data class CborInt(public val value: Long) : CborValue() {
    override fun toString(): String = value.toString()
}

/** Major type 2. */
public class CborBytes(bytes: ByteArray) : CborValue() {
    private val content = bytes.copyOf()

    public val bytes: ByteArray get() = content.copyOf()

    public val size: Int get() = content.size

    override fun equals(other: Any?): Boolean = other is CborBytes && content.contentEquals(other.content)

    override fun hashCode(): Int = content.contentHashCode()

    override fun toString(): String = "h'${content.toHex()}'"
}

/** Major type 3, always valid UTF-8. */
public data class CborText(public val value: String) : CborValue() {
    override fun toString(): String = "\"$value\""
}

/** Major type 4. */
public data class CborArray(public val items: List<CborValue>) : CborValue() {
    public constructor(vararg items: CborValue) : this(items.toList())

    public val size: Int get() = items.size

    public operator fun get(index: Int): CborValue = items[index]

    override fun toString(): String = items.joinToString(prefix = "[", postfix = "]")
}

/**
 * Major type 5. Entries keep the order they were given or decoded in, because COSE and EDHOC structures
 * are compared byte for byte. Use [sortedDeterministically] for RFC 8949 §4.2.1 key order.
 *
 * A map decoded with [CborStrictness.LENIENT], the default, or built by hand can hold a key twice: see
 * [hasDuplicateKeys].
 */
public data class CborMap(public val entries: List<Pair<CborValue, CborValue>>) : CborValue() {
    public constructor(vararg entries: Pair<CborValue, CborValue>) : this(entries.toList())

    public val size: Int get() = entries.size

    public operator fun get(key: CborValue): CborValue? = entries.firstOrNull { it.first == key }?.second

    /** Lookup by integer label, the common case for COSE. */
    public operator fun get(label: Long): CborValue? = get(CborInt(label))

    public operator fun get(label: Int): CborValue? = get(CborInt(label.toLong()))

    public operator fun get(key: String): CborValue? = get(CborText(key))

    /**
     * Whether two entries have the same key, compared by its encoding. [get] returns the first of them, another
     * implementation may take the last, so a protocol refuses such a map (RFC 8949 §5.6, RFC 9052 §9).
     */
    public fun hasDuplicateKeys(): Boolean {
        val keys = entries.map { it.first.encode() }.sortedWith(encodingOrder)
        return (1 until keys.size).any { keys[it].contentEquals(keys[it - 1]) }
    }

    /**
     * The deterministic form of this map (RFC 8949 §4.2.1): the keys of every map, this one and all in it, sorted by
     * the bytewise order of their own deterministic encodings.
     */
    public fun sortedDeterministically(): CborMap =
        CborMap(
            entries.map { (key, value) -> sorted(key) to sorted(value) }
                .map { entry -> entry.first.encode() to entry }
                .sortedWith { a, b -> encodingOrder.compare(a.first, b.first) }
                .map { it.second },
        )

    override fun toString(): String = entries.joinToString(prefix = "{", postfix = "}") { "${it.first}: ${it.second}" }

    private companion object {
        val encodingOrder = Comparator<ByteArray> { a, b -> compareEncodings(a, 0, a.size, b, 0, b.size) }

        fun sorted(value: CborValue): CborValue = when (value) {
            is CborMap -> value.sortedDeterministically()
            is CborArray -> CborArray(value.items.map(::sorted))
            is CborTag -> CborTag(value.tag, sorted(value.value))
            else -> value
        }
    }
}

/** Major type 6. */
public data class CborTag(public val tag: Long, public val value: CborValue) : CborValue() {
    override fun toString(): String = "$tag($value)"
}

/** Simple values `false` and `true`. */
public data class CborBool(public val value: Boolean) : CborValue() {
    override fun toString(): String = value.toString()
}

public data object CborNull : CborValue() {
    override fun toString(): String = "null"
}

public data object CborUndefined : CborValue() {
    override fun toString(): String = "undefined"
}

/** Other simple values (major type 7, 0..19 and 32..255). */
public data class CborSimple(public val value: Int) : CborValue() {
    init {
        require(value in 0..19 || value in 32..255) { "Not an unassigned simple value: $value" }
    }

    override fun toString(): String = "simple($value)"
}

// Small builders that keep protocol code close to the CDDL it implements.

public fun Int.toCbor(): CborInt = CborInt(toLong())

public fun Long.toCbor(): CborInt = CborInt(this)

public fun String.toCbor(): CborText = CborText(this)

public fun ByteArray.toCbor(): CborBytes = CborBytes(this)

public fun Boolean.toCbor(): CborBool = CborBool(this)

/**
 * The value of an integer.
 *
 * @throws CborException for any other item; the message names its type.
 */
@Throws(KcoapException::class)
public fun CborValue.asLong(): Long = (this as? CborInt)?.value ?: throw unexpected("an integer")

/**
 * The value of an integer in the Int range.
 *
 * @throws CborException for a greater one and any other item.
 */
@Throws(KcoapException::class)
public fun CborValue.asInt(): Int {
    val value = asLong()
    if (value !in Int.MIN_VALUE..Int.MAX_VALUE) throw CborException("Integer $value does not fit an Int")
    return value.toInt()
}

/**
 * The bytes of a byte string.
 *
 * @throws CborException for any other item.
 */
@Throws(KcoapException::class)
public fun CborValue.asBytes(): ByteArray = (this as? CborBytes)?.bytes ?: throw unexpected("a byte string")

/**
 * The text of a text string.
 *
 * @throws CborException for any other item.
 */
@Throws(KcoapException::class)
public fun CborValue.asText(): String = (this as? CborText)?.value ?: throw unexpected("a text string")

/**
 * This value as an array.
 *
 * @throws CborException for any other item.
 */
@Throws(KcoapException::class)
public fun CborValue.asArray(): CborArray = this as? CborArray ?: throw unexpected("an array")

/**
 * This value as a map.
 *
 * @throws CborException for any other item.
 */
@Throws(KcoapException::class)
public fun CborValue.asMap(): CborMap = this as? CborMap ?: throw unexpected("a map")

/** Names the type only: the value is often a peer's, and its text would end up in this side's logs. */
private fun CborValue.unexpected(expected: String): CborException {
    val type = when (this) {
        is CborInt -> if (value >= 0) CborType.UNSIGNED else CborType.NEGATIVE
        is CborBytes -> CborType.BYTES
        is CborText -> CborType.TEXT
        is CborArray -> CborType.ARRAY
        is CborMap -> CborType.MAP
        is CborTag -> CborType.TAG
        is CborBool, CborNull, CborUndefined, is CborSimple -> CborType.SIMPLE
    }
    return CborException("Expected $expected, found $type")
}
