package dev.kcoap.cbor

import dev.kcoap.cbor.CborStrictness.DETERMINISTIC
import dev.kcoap.cbor.CborStrictness.LENIENT
import dev.kcoap.cbor.CborStrictness.STRICT
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The strict modes of the reader, and its bounds on input from a peer. */
class CborStrictnessTest {
    /** RFC 8949 §4.1: every head has one shortest form. The boundary value of each length is in the accepted list. */
    @Test
    fun strictRefusesHeadsThatAreLongerThanNeeded() {
        val longer = listOf(
            "1800", "1817", "190017", "1900ff", "1a0000ffff", "1b00000000ffffffff", // unsigned
            "3817", "3900ff", "3a0000ffff", "3b00000000ffffffff", // negative
            "580101", "59000101", "5a0000000101", // byte strings
            "780161", "79000161", // text strings
            "980100", "990001" + "00", // arrays
            "b8010000", "b900010000", // maps
            "d81700", "d900ff00", "da0000ffff00", "db00000000ffffffff00", // tags
        )
        for (hex in longer) {
            val value = Cbor.decode(hex.hexToBytes())
            assertTrue(value.encode().size < hex.length / 2, "$hex is not the preferred encoding of $value")
            for (strictness in listOf(STRICT, DETERMINISTIC)) {
                val failure = assertFailsWith<CborException>("$strictness $hex") { Cbor.decode(hex.hexToBytes(), strictness) }
                assertEquals("Not the shortest encoding (at byte 0)", failure.message, hex)
            }
        }
        val shortest = listOf(
            "17", "1818", "18ff", "190100", "19ffff", "1a00010000", "1affffffff", "1b0000000100000000", "37", "3818",
            "390100", "3a00010000", "3b0000000100000000", "4101", "6161", "8100", "a10000", "d700", "d81800", "d9010000",
            "f0", "f820", "f8ff",
        )
        for (hex in shortest) assertEquals(hex, Cbor.decode(hex.hexToBytes(), DETERMINISTIC).encode().toHex())
    }

    /** A length inside an item is refused at the byte where it is, by the reads of one head too. */
    @Test
    fun strictChecksEveryHeadItReads() {
        val nested = assertFailsWith<CborException> { Cbor.decode("8201a1021800".hexToBytes(), STRICT) }
        assertEquals(4, nested.offset)
        val reads = mapOf<String, (CborReader) -> Any?>(
            "1800" to { it.readInt() },
            "580101" to { it.readBytes() },
            "780161" to { it.readText() },
            "980100" to { it.readArrayHeader() },
            "b8010000" to { it.readMapHeader() },
            "d81700" to { it.readTag() },
            "1801" to { it.skip() },
            "1802" to { it.readEncodedItem() },
        )
        for ((hex, read) in reads) {
            read(CborReader(hex.hexToBytes()))
            assertFailsWith<CborException>(hex) { read(CborReader(hex.hexToBytes(), strictness = STRICT)) }
        }
    }

    /** RFC 8949 §5.6: a map with the same key twice is not valid, whatever the depth and the type of the key. */
    @Test
    fun strictRefusesRepeatedKeysAtEveryDepth() {
        val repeated = mapOf(
            "a201000100" to 3,
            "a301000200" + "0100" to 5,
            "a3020001000200" to 5, // apart, and out of order
            "a24101004101" + "00" to 4,
            "a26161006161" + "00" to 4,
            "a2810100810100" to 4,
            "a2f500f500" to 3,
            "81a201000100" to 4,
            "a101a201000100" to 5,
            "a1a20100010000" to 4,
            "d818a201000100" to 5,
        )
        for ((hex, offset) in repeated) {
            Cbor.decode(hex.hexToBytes())
            for (strictness in listOf(STRICT, DETERMINISTIC)) {
                val failure = assertFailsWith<CborException>("$strictness $hex") { Cbor.decode(hex.hexToBytes(), strictness) }
                assertEquals("Map with the same key twice (at byte $offset)", failure.message, hex)
            }
        }
        // Different types and different maps are different keys; the same value twice is fine.
        for (hex in listOf("a4010020004101006101" + "00", "82a10100a10100", "a201a101000200")) {
            Cbor.decode(hex.hexToBytes(), DETERMINISTIC)
        }
    }

    /** RFC 8949 §4.2.1: only the deterministic mode asks for an order, bytewise and not length first (§4.2.3). */
    @Test
    fun onlyDeterministicRefusesUnsortedKeys() {
        val unsorted = "a3010003000200".hexToBytes()
        assertEquals(3, (Cbor.decode(unsorted, STRICT) as CborMap).size)
        val failure = assertFailsWith<CborException> { Cbor.decode(unsorted, DETERMINISTIC) }
        assertEquals("Map keys are not in bytewise order (at byte 3)", failure.message)
        // RFC 8949 §4.2.1 lists 10, 100, -1, "z", "aa", [100], [-1], false in this order.
        val sorted = "a8 0a00 186400 2000 617a00 62616100 81186400 812000 f400".replace(" ", "")
        assertEquals(sorted, Cbor.decode(sorted.hexToBytes(), DETERMINISTIC).encode().toHex())
        assertFailsWith<CborException> { Cbor.decode("81a202000100".hexToBytes(), DETERMINISTIC) }
    }

    /** What a strict mode accepts has one encoding, so decoding and encoding give the same bytes back. */
    @Test
    fun strictDecodingAndEncodingReturnTheSameBytes() {
        val random = Random(0xCB3)
        var accepted = 0
        repeat(ITERATIONS) {
            val value = randomValue(random, depth = 3)
            val encoded = value.encode()
            val hasRepeatedKey = repeatsAKey(value)
            assertEquals(value, Cbor.decode(encoded))
            if (hasRepeatedKey) {
                assertFailsWith<CborException>(value.toString()) { Cbor.decode(encoded, STRICT) }
            } else {
                accepted++
                assertContentEquals(encoded, Cbor.decode(encoded, STRICT).encode())
                val sorted = CborMap(CborInt(0) to value).sortedDeterministically()
                assertEquals(sorted, Cbor.decode(sorted.encode(), DETERMINISTIC))
            }
        }
        assertTrue(accepted in ITERATIONS / 4 until ITERATIONS, "both kinds are covered: $accepted accepted")
    }

    /** Whatever a strict mode accepts of random bytes is exactly what encoding its values gives. */
    @Test
    fun strictAcceptsOnlyPreferredEncodings() {
        val random = Random(0xCB4)
        repeat(ITERATIONS * 10) {
            val input = random.nextBytes(random.nextInt(1, 12))
            val items = try {
                Cbor.decodeSequence(input, STRICT)
            } catch (_: CborException) {
                return@repeat
            }
            assertContentEquals(input, Cbor.encodeSequence(items))
        }
    }

    @Test
    fun hasDuplicateKeysComparesEncodings() {
        assertFalse(CborMap().hasDuplicateKeys())
        assertFalse(CborMap(1.toCbor() to 0.toCbor(), "1".toCbor() to 0.toCbor(), byteArrayOf(0x31).toCbor() to 0.toCbor()).hasDuplicateKeys())
        assertTrue(CborMap(1.toCbor() to 0.toCbor(), 2.toCbor() to 0.toCbor(), 1L.toCbor() to 1.toCbor()).hasDuplicateKeys())
    }

    /** Every item counts once, nested or not, and across the reads of one reader. */
    @Test
    fun maxItemsBoundsAllReadsOfAReader() {
        val item = "8301a10203d81804".hexToBytes() // [1, {2: 3}, 24(4)]: seven items
        assertEquals(3, (Cbor.decode(item, LENIENT, maxItems = 7) as CborArray).size)
        val failure = assertFailsWith<CborException> { Cbor.decode(item, LENIENT, maxItems = 6) }
        assertEquals("More than 6 data items (at byte 7)", failure.message)

        val sequence = CborReader("0102030405".hexToBytes(), maxItems = 4)
        sequence.readInt()
        sequence.readValue()
        sequence.skip()
        sequence.readEncodedItem()
        assertEquals("More than 4 data items (at byte 4)", assertFailsWith<CborException> { sequence.readInt() }.message)
        assertEquals(5, Cbor.decodeSequence("0102030405".hexToBytes(), STRICT, maxItems = 5).size)
        assertFailsWith<CborException> { Cbor.decodeSequence("0102030405".hexToBytes(), STRICT, maxItems = 4) }
        assertFailsWith<IllegalArgumentException> { CborReader(item, maxItems = 0) }
    }

    /** The check that builds no string agrees with the standard library's decoder on every platform. */
    @Test
    fun utf8CheckAgreesWithTheStandardLibrary() {
        val edges = listOf(
            "7f", "80", "bf", "c080", "c1bf", "c280", "dfbf", "c2", "c27f", "c2c0", "e08080", "e09fbf", "e0a080", "e180", "e1807f", "ecbfbf",
            "ed9fbf", "eda080", "edbfbf", "ee8080", "efbfbf", "f0808080", "f08fbfbf", "f0908080", "f3bfbfbf", "f48fbfbf",
            "f4908080", "f5808080", "ff", "f09080", "61c3bc62e6b0b4",
        ).map { it.hexToBytes() }
        val random = Random(0xCB5)
        val mixed = List(ITERATIONS) {
            // Mostly lead and continuation bytes, which random bytes rarely combine into characters.
            ByteArray(random.nextInt(1, 6)) { i ->
                (if (i == 0) random.nextInt(0xC0, 0x100) else random.nextInt(0x78, 0xC8)).toByte()
            }
        }
        for (bytes in edges + mixed) {
            val expected = try {
                bytes.decodeToString(throwOnInvalidSequence = true)
            } catch (_: CharacterCodingException) {
                null
            }
            assertEquals(expected != null, isUtf8(bytes, 0, bytes.size), bytes.toHex())
            val encoded = CborWriter().writeBytes(bytes).toByteArray().also { it[0] = (it[0].toInt() or 0x20).toByte() }
            if (expected == null) {
                assertFailsWith<CborException> { CborReader(encoded).skip() }
                assertFailsWith<CborException> { CborReader(encoded).readText() }
            } else {
                assertEquals(CborText(expected), Cbor.decode(encoded))
            }
        }
    }

    private fun randomValue(random: Random, depth: Int): CborValue = when (random.nextInt(if (depth == 0) 6 else 9)) {
        0 -> CborInt(random.nextLong())
        1 -> CborInt(random.nextLong(-300, 300))
        2 -> CborBytes(random.nextBytes(random.nextInt(0, 30)))
        3 -> CborText("ü".repeat(random.nextInt(0, 20)))
        4 -> CborBool(random.nextBoolean())
        5 -> listOf(CborNull, CborUndefined, CborSimple(random.nextInt(32, 256)), CborSimple(random.nextInt(0, 20))).random(random)
        6 -> CborArray(List(random.nextInt(0, 4)) { randomValue(random, depth - 1) })
        7 -> CborTag(random.nextLong(0, 100_000), randomValue(random, depth - 1))
        else -> CborMap(List(random.nextInt(0, 5)) { CborInt(random.nextLong(0, 8)) to randomValue(random, depth - 1) })
    }

    private fun repeatsAKey(value: CborValue): Boolean = when (value) {
        is CborMap -> value.entries.distinctBy { it.first }.size != value.size || value.entries.any { repeatsAKey(it.second) }
        is CborArray -> value.items.any(::repeatsAKey)
        is CborTag -> repeatsAKey(value.value)
        else -> false
    }

    private companion object {
        const val ITERATIONS = 2_000
    }
}
