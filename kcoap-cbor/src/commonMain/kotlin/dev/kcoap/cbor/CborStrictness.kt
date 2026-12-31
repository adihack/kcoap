package dev.kcoap.cbor

/**
 * What [CborReader] and [Cbor.decode] demand of an encoding beyond what they always check. RFC 8949 allows several
 * encodings of one value, and calls a map that repeats a key well-formed but not valid (§5.6); a protocol that hashes
 * or authenticates encodings needs two implementations to read the same thing in the same bytes.
 *
 * The content of tags is not checked against the tag (§5.3.2): the reader hands both on and interprets no tag.
 */
public enum class CborStrictness {
    /** Any encoding of a value the reader supports: longer heads than needed, repeated keys, any key order. */
    LENIENT,

    /**
     * Preferred serialization (RFC 8949 §4.1: every head as short as possible) and no map with the same key twice
     * (§5.6), in any key order. COSE forbids processing a map with a repeated label (RFC 9052 §9).
     */
    STRICT,

    /** [STRICT], and the keys of every map in bytewise order: core deterministic encoding (RFC 8949 §4.2.1). */
    DETERMINISTIC,
}
