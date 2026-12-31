package dev.kcoap.cbor

import java.lang.management.ManagementFactory
import kotlin.test.Test
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * What hostile input can make the reader allocate, measured on the JVM: a body arrives before anyone is
 * authenticated (an EDHOC message_1), so its cost must stay close to its size.
 */
class CborAllocationTest {
    /** 32 arrays, each inside the one before it and each claiming that everything after it are its items. */
    private fun nestedClaims(size: Int): ByteArray {
        val input = ByteArray(size)
        for (level in 0 until 32) {
            val start = level * 5
            val claimed = size - start - 5
            input[start] = 0x9A.toByte()
            for (i in 0 until 4) input[start + 1 + i] = (claimed ushr (24 - 8 * i)).toByte()
        }
        return input
    }

    /** One array of as many one-byte integers as fit. */
    private fun tinyItems(size: Int): ByteArray {
        val count = size - 5
        val input = ByteArray(size)
        input[0] = 0x9A.toByte()
        for (i in 0 until 4) input[1 + i] = (count ushr (24 - 8 * i)).toByte()
        return input
    }

    @Test
    fun nestedCountsAreRejectedBeforeAnythingIsBuilt() {
        val input = nestedClaims(MEGABYTE)
        for ((name, read) in readers) {
            val allocated = allocatedBytes { assertFailsWith<CborException>(name) { read(CborReader(input)) } }
            assertTrue(allocated < SMALL, "$name allocated $allocated bytes")
        }
    }

    /** Skipping an item, and taking its exact bytes, does not build its values. */
    @Test
    fun skippingAndSlicingBuildNoValues() {
        val input = tinyItems(MEGABYTE)
        val skipped = allocatedBytes { CborReader(input).skip() }
        assertTrue(skipped < SMALL, "skip allocated $skipped bytes")
        val sliced = allocatedBytes { CborReader(input).readEncodedItem() }
        assertTrue(sliced < MEGABYTE + SMALL, "readEncodedItem allocated $sliced bytes")
    }

    /** A read of the wrong type names it from its first byte, however large the item is. */
    @Test
    fun readsOfTheWrongTypeBuildNoValues() {
        val input = tinyItems(MEGABYTE)
        val reads = mapOf<String, (CborReader) -> Any?>(
            "readInt" to { it.readInt() },
            "readBytes" to { it.readBytes() },
            "readText" to { it.readText() },
            "readMapHeader" to { it.readMapHeader() },
            "readTag" to { it.readTag() },
            "readBool" to { it.readBool() },
            "readNull" to { it.readNull() },
        )
        for ((name, read) in reads) {
            val allocated = allocatedBytes { assertFailsWith<CborException>(name) { read(CborReader(input)) } }
            assertTrue(allocated < SMALL, "$name allocated $allocated bytes")
        }
    }

    /** What [CborReader]'s KDoc says about accepted input, and that [CborReader]'s `maxItems` refuses it unbuilt. */
    @Test
    fun acceptedInputCostsAFewDozenBytesPerByteUnlessItemsAreBounded() {
        val input = tinyItems(MEGABYTE)
        val built = allocatedBytes { Cbor.decode(input) }
        assertTrue(built < 60L * MEGABYTE, "decode allocated $built bytes")
        val refused = allocatedBytes { assertFailsWith<CborException> { Cbor.decode(input, CborStrictness.STRICT, maxItems = 1024) } }
        assertTrue(refused < SMALL, "a bounded decode allocated $refused bytes")
    }

    /** What a strict mode remembers to compare map keys, also for input it then refuses, as the KDoc says. */
    @Test
    fun comparingMapKeysCostsLessThanTheirValuesWould() {
        val count = (MEGABYTE - 5) / 2
        val input = ByteArray(5 + 2 * count)
        input[0] = 0xBA.toByte()
        for (i in 0 until 4) input[1 + i] = (count ushr (24 - 8 * i)).toByte()
        val lenient = allocatedBytes { CborReader(input).skip() }
        assertTrue(lenient < SMALL, "a lenient skip allocated $lenient bytes")
        val strict = allocatedBytes {
            assertFailsWith<CborException> { CborReader(input, strictness = CborStrictness.STRICT).skip() }
        }
        assertTrue(strict < 50L * count, "a strict skip allocated $strict bytes for $count keys")
    }

    private val readers = mapOf<String, (CborReader) -> Any?>(
        "readValue" to { it.readValue() },
        "readEncodedItem" to { it.readEncodedItem() },
        "skip" to { it.skip() },
    )

    /** The least of a few runs: the coverage agent's probes allocate until the code under test is compiled. */
    private fun allocatedBytes(block: () -> Unit): Long {
        val threads = ManagementFactory.getThreadMXBean() as com.sun.management.ThreadMXBean
        val thread = Thread.currentThread().id
        return (1..5).minOf {
            val before = threads.getThreadAllocatedBytes(thread)
            block()
            threads.getThreadAllocatedBytes(thread) - before
        }
    }

    private companion object {
        const val MEGABYTE = 1 shl 20

        /** Room for the reader and an exception with its stack trace. */
        const val SMALL = 64 * 1024
    }
}
