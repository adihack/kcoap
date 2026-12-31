package dev.kcoap.coap.server

import dev.kcoap.coap.ContentFormat
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals

/** The hash behind the ETags the server derives; what it does with them is in EntityTagValidationTest. */
class EntityTagsTest {
    /** The reference implementation's test: the key 00..0f and the message 00 01 02 ... of [size] bytes, 8 at least. */
    private fun vector(size: Int): String {
        val data = ByteArray(size - 8) { (it + 8).toByte() }
        return sipHash24(0x0706050403020100, 0x0f0e0d0c0b0a0908, prefix = 0x0706050403020100, data).toULong().toString(16)
    }

    @Test
    fun sipHash24GivesThePublishedVectors() {
        assertEquals("93f5f5799a932462", vector(8))
        assertEquals("a129ca6149be45e5", vector(15), "Appendix A of the paper")
        assertEquals("958a324ceb064572", vector(63))
    }

    @Test
    fun eachPartOfARepresentationChangesItsTag() {
        val tags = EntityTags(1, 2)
        val body = "state".encodeToByteArray()
        val tag = tags.of(body, ContentFormat.TEXT_PLAIN)

        assertEquals(8, tag.size)
        assertContentEquals(tag, tags.of(body, ContentFormat.TEXT_PLAIN))
        val others = listOf(
            tags.of(body, ContentFormat.CBOR),
            tags.of(body, null),
            tags.of("State".encodeToByteArray(), ContentFormat.TEXT_PLAIN),
            tags.of(ByteArray(0), ContentFormat.TEXT_PLAIN),
            EntityTags(1, 3).of(body, ContentFormat.TEXT_PLAIN),
            EntityTags(3, 2).of(body, ContentFormat.TEXT_PLAIN),
        )
        assertEquals(7, (others + tag).map { it.toList() }.toSet().size, "all differ")
    }

    @Test
    fun everyServerHasAKeyOfItsOwn() {
        val tags = List(8) { EntityTags.random().of(ByteArray(4), null).toList() }

        assertEquals(8, tags.toSet().size)
    }
}
