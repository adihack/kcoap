package dev.kcoap.cbor

import kotlin.test.Test
import kotlin.test.assertEquals

/** Code compiled against 0.1.0 calls the signatures of 0.1.0, which source code no longer sees. */
class BinaryCompatibilityTest {
    @Test
    fun theReaderConstructorOf0_1_0ReadsLeniently() {
        val int = Int::class.javaPrimitiveType
        val constructor = CborReader::class.java.getDeclaredConstructor(ByteArray::class.java, int, int, int)
        val nonShortest = byteArrayOf(0, 0x18, 5)
        assertEquals(5, constructor.newInstance(nonShortest, 1, 3, 32).readInt())
    }
}
