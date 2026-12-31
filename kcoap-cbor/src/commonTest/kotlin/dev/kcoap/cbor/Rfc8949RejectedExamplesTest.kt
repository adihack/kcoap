package dev.kcoap.cbor

import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The examples of RFC 8949 that kcoap refuses: what Appendix A shows beyond the reader's subset, each with the reason
 * it gives, and all of Appendix F, encodings that are not well-formed. `CborTest` holds the examples it accepts.
 */
class Rfc8949RejectedExamplesTest {
    @Test
    fun appendixAFloatingPointExamplesAreRefused() {
        val floats = listOf(
            "f90000", "f98000", "f93c00", "fb3ff199999999999a", "f93e00", "f97bff", "fa47c35000", "fa7f7fffff",
            "fb7e37e43c8800759c", "f90001", "f90400", "f9c400", "fbc010666666666666", "f97c00", "f97e00", "f9fc00",
            "fa7f800000", "fa7fc00000", "faff800000", "fb7ff0000000000000", "fb7ff8000000000000", "fbfff0000000000000",
        )
        for (hex in floats) assertRefused(hex, "Floating-point values are not supported (at byte 0)")
        // 1(1363896240.5), a date with a fraction of a second.
        assertRefused("c1fb41d452d9ec200000", "Floating-point values are not supported (at byte 1)")
    }

    @Test
    fun appendixAIntegersBeyondLongAreRefusedAndBignumsStayTaggedBytes() {
        assertRefused("1bffffffffffffffff", "Integer exceeds the Long range (at byte 0)")
        assertRefused("3bffffffffffffffff", "Integer exceeds the Long range (at byte 0)")
        // 18446744073709551616 and -18446744073709551617: tags 2 and 3 are handed on like any other tag.
        val magnitude = CborBytes("010000000000000000".hexToBytes())
        for ((tag, hex) in listOf(2L to "c249010000000000000000", 3L to "c349010000000000000000")) {
            assertEquals(CborTag(tag, magnitude), Cbor.decode(hex.hexToBytes(), CborStrictness.DETERMINISTIC))
            assertEquals(hex, CborTag(tag, magnitude).encode().toHex())
        }
    }

    @Test
    fun appendixAIndefiniteLengthExamplesAreRefused() {
        val examples = mapOf(
            "5f42010243030405ff" to 0,
            "7f657374726561646d696e67ff" to 0,
            "9fff" to 0,
            "9f018202039f0405ffff" to 0,
            "9f01820203820405ff" to 0,
            "83018202039f0405ff" to 5,
            "83019f0203ff820405" to 2,
            "9f0102030405060708090a0b0c0d0e0f101112131415161718181819ff" to 0,
            "bf61610161629f0203ffff" to 0,
            "826161bf61626163ff" to 3,
            "bf6346756ef563416d7421ff" to 0,
        )
        for ((hex, offset) in examples) {
            assertRefused(hex, "Indefinite-length items are not supported (at byte $offset)")
        }
    }

    @Test
    fun appendixFTooLittleDataIsRefused() {
        val truncated = listOf(
            // End of input in a head.
            "18", "19", "1a", "1b", "1901", "1a0102", "1b01020304050607", "38", "58", "78", "98", "9a01ff00", "b8",
            "d8", "f8", "f900", "fa0000", "fb000000",
            // Strings with short data.
            "41", "61", "5affffffff00", "5bffffffffffffffff010203", "7affffffff00", "7b7fffffffffffffff010203",
            // Maps and arrays without enough items.
            "81", "818181818181818181", "8200", "a1", "a20102", "a100", "a2000000",
            // A tag without content.
            "c0",
            // Indefinite lengths that are never closed.
            "5f4100", "7f6100", "9f", "9f0102", "bf", "bf01020102", "819f", "9f8000", "9f9f9f9f9fffffffff",
            "9f819f819f9fffffff",
        )
        for (hex in truncated) assertRefusedByEveryRead(hex)
    }

    @Test
    fun appendixFSyntaxErrorsAreRefused() {
        val malformed = listOf(
            // Reserved additional information.
            "1c", "1d", "1e", "3c", "3d", "3e", "5c", "5d", "5e", "7c", "7d", "7e", "9c", "9d", "9e", "bc", "bd", "be",
            "dc", "dd", "de", "fc", "fd", "fe",
            // Two-byte encodings of simple values below 32.
            "f800", "f801", "f818", "f81f",
            // Chunks of the wrong type or of indefinite length.
            "5f00ff", "5f21ff", "5f6100ff", "5f80ff", "5fa0ff", "5fc000ff", "5fe0ff", "7f4100ff", "5f5f4100ffff",
            "7f7f6100ffff",
            // A break where none belongs.
            "ff", "81ff", "8200ff", "a1ff", "a1ff00", "a100ff", "a20000ff", "9f81ff", "9f829f819f9fffffffff", "bf00ff",
            "bf000000ff",
            // Integers and tags of indefinite length.
            "1f", "3f", "df",
        )
        for (hex in malformed) assertRefusedByEveryRead(hex)
    }

    private fun assertRefused(hex: String, message: String) {
        val failure = assertFailsWith<CborException>(hex) { Cbor.decode(hex.hexToBytes()) }
        assertEquals(message, failure.message, hex)
        assertRefusedByEveryRead(hex)
    }

    /** Skipping an item and taking its bytes refuse what reading its value refuses, at the same byte. */
    private fun assertRefusedByEveryRead(hex: String) {
        val value = assertFailsWith<CborException>(hex) { CborReader(hex.hexToBytes()).readValue() }
        assertTrue(value.offset in 0..hex.length / 2, "$hex: ${value.offset}")
        val skipped = assertFailsWith<CborException>(hex) { CborReader(hex.hexToBytes()).skip() }
        val sliced = assertFailsWith<CborException>(hex) { CborReader(hex.hexToBytes()).readEncodedItem() }
        assertEquals(listOf(value.message, value.message), listOf(skipped.message, sliced.message), hex)
    }
}
