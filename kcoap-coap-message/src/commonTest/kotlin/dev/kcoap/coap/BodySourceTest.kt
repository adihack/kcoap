package dev.kcoap.coap

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

/** Bodies that are read in pieces (ADR 0032). */
class BodySourceTest {
    private val bytes = byteArrayOf(1, 2, 3, 4)
    private val etag = byteArrayOf(7)

    @Test
    fun bytesAreASource() = runTest {
        val source = bytes.asBodySource()
        assertEquals(4L, source.size)
        assertContentEquals(byteArrayOf(2, 3), source.read(1, 2))
        assertContentEquals(bytes, source.read(0, 4))
        assertContentEquals(ByteArray(0), source.readExactly(4, 0))
    }

    @Test
    fun aSourceThatGivesAnotherNumberOfBytesIsFoundOut() = runTest {
        val source = BodySource(10) { offset, length -> ByteArray(if (offset == 0L) length else length - 1) }
        assertEquals(5, source.readExactly(0, 5).size)
        assertFailsWith<IllegalStateException> { source.readExactly(5, 5) }
        assertContentEquals(ByteArray(0), BodySource(10) { _, _ -> error("not asked") }.readExactly(3, 0))
    }

    @Test
    fun aSourceHasASize() {
        assertEquals(0L, BodySource(0) { _, _ -> bytes }.size)
        assertEquals(BodySource.MAX_SIZE, BodySource(BodySource.MAX_SIZE) { _, _ -> bytes }.size)
        assertFailsWith<IllegalArgumentException> { BodySource(-1) { _, _ -> bytes } }
    }

    @Test
    fun aResponseWithASourceHasNoPayloadAtHand() = runTest {
        val response = CoapResponse.content(bytes.asBodySource(), etag, ContentFormat.CBOR)

        assertEquals(CoapCode.CONTENT, response.code)
        assertEquals(4, response.payloadSize)
        assertEquals(ContentFormat.CBOR, response.options.contentFormat)
        assertContentEquals(etag, response.options.etags.single())
        assertFailsWith<IllegalStateException> { response.payload }
        assertFailsWith<IllegalStateException> { response.payloadAsText() }
        assertFailsWith<IllegalStateException> { response.toMessage(ByteArray(0)) }
        assertContentEquals(byteArrayOf(2, 3), response.payloadSlice(1, 3))
        assertTrue("4" in response.toString(), response.toString())
        assertNull(CoapResponse.content(bytes.asBodySource(), etag).options.contentFormat)
    }

    /** The ETag says that two blocks are of the same body, as nothing else does. */
    @Test
    fun aSourceNeedsAnETag() {
        assertFailsWith<IllegalArgumentException> { CoapResponse.content(bytes.asBodySource(), ByteArray(0)) }
        assertFailsWith<IllegalArgumentException> { CoapResponse.content(bytes.asBodySource(), ByteArray(9)) }
    }

    @Test
    fun aSmallSourceCanBeHeld() = runTest {
        val response = CoapResponse.content(bytes.asBodySource(), etag)
        assertContentEquals(bytes, response.held(4).payload)
        assertFailsWith<IllegalStateException> { response.held(3).payload }
        val plain = CoapResponse.content(bytes)
        assertTrue(plain.held(0) === plain)
    }

    @Test
    fun theETagSaysWhetherResponsesAreTheSame() {
        val response = CoapResponse.content(bytes.asBodySource(), etag)
        assertEquals(response, CoapResponse.content(bytes.asBodySource(), etag))
        assertEquals(response.hashCode(), CoapResponse.content(bytes.asBodySource(), etag).hashCode())
        assertNotEquals(response, CoapResponse.content(bytes.asBodySource(), byteArrayOf(8)))
        assertFalse(response == CoapResponse.content(bytes))
    }
}
