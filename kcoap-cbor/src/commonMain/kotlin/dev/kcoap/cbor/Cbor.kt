package dev.kcoap.cbor

/** Entry points for whole-buffer encoding and decoding. */
public object Cbor {
    public fun encode(value: CborValue): ByteArray = value.encode()

    /** Decodes exactly one data item; trailing bytes are an error. */
    public fun decode(bytes: ByteArray): CborValue = decode(bytes, CborStrictness.LENIENT)

    /**
     * Decodes exactly one data item whose encoding keeps to [strictness]; trailing bytes are an error, and so are more
     * than [maxItems] data items in it, as [CborReader] counts them.
     */
    public fun decode(bytes: ByteArray, strictness: CborStrictness, maxItems: Int = Int.MAX_VALUE): CborValue {
        val reader = CborReader(bytes, strictness = strictness, maxItems = maxItems)
        val value = reader.readValue()
        if (!reader.isAtEnd) throw CborException("${reader.remaining} trailing bytes after the data item", reader.position)
        return value
    }

    /** Decodes a CBOR sequence (RFC 8742): zero or more items back to back. */
    public fun decodeSequence(bytes: ByteArray): List<CborValue> = decodeSequence(bytes, CborStrictness.LENIENT)

    /**
     * Decodes a CBOR sequence (RFC 8742) whose items keep to [strictness] and are not more than [maxItems] in all, as
     * [CborReader] counts them.
     */
    public fun decodeSequence(
        bytes: ByteArray,
        strictness: CborStrictness,
        maxItems: Int = Int.MAX_VALUE,
    ): List<CborValue> {
        val reader = CborReader(bytes, strictness = strictness, maxItems = maxItems)
        val items = mutableListOf<CborValue>()
        while (!reader.isAtEnd) items += reader.readValue()
        return items
    }

    /** Encodes [items] as a CBOR sequence: their encodings concatenated. */
    public fun encodeSequence(items: List<CborValue>): ByteArray {
        val writer = CborWriter()
        items.forEach { writer.write(it) }
        return writer.toByteArray()
    }
}
