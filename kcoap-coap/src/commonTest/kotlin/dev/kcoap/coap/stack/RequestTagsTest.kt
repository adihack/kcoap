package dev.kcoap.coap.stack

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.test.runTest

/** RFC 9175 §3.4, §3.5: which operations go without a Request-Tag, and what the others get. */
class RequestTagsTest {
    private val peer = Endpoint.Udp("192.0.2.1", 5683)
    private val lifetime = 247.seconds

    private fun key(path: String): OperationKey =
        OperationKey.ofUpload(peer, CoapMessage.request(CoapCode.PUT) { options { uriPath(path) } })

    private suspend fun RequestTags.end(path: String, now: Duration, isConcluded: Boolean = false) =
        release(key(path), tag = null, isConcluded, now, lifetime)

    @Test
    fun onlyTheFirstOperationGoesWithoutAndNoValueComesTwice() = runTest {
        val tags = RequestTags()
        assertNull(tags.acquire(key("a"), 0.seconds))
        assertNull(tags.acquire(key("b"), 0.seconds), "another resource is not matchable")
        val second = assertNotNull(tags.acquire(key("a"), 0.seconds))
        assertContentEquals(byteArrayOf(1), second)
        assertContentEquals(byteArrayOf(2), tags.acquire(key("b"), 0.seconds))

        tags.release(key("a"), second, isConcluded = false, 1.seconds, lifetime)
        assertContentEquals(byteArrayOf(3), tags.acquire(key("a"), 1.seconds), "the first is still under way")
        tags.end("a", 1.seconds, isConcluded = true)
        assertNull(tags.acquire(key("a"), 1.seconds))
        assertContentEquals(byteArrayOf(4), tags.fresh())
        repeat(251) { tags.fresh() }
        assertContentEquals(byteArrayOf(1, 0), tags.fresh(), "as short as the count allows")
    }

    @Test
    fun rfc9175Section3_4AnOperationThatDidNotConcludeKeepsTheAbsentOptionForItsLifetime() = runTest {
        val tags = RequestTags()
        tags.acquire(key("a"), 0.seconds)
        tags.end("a", 10.seconds)

        assertNotNull(tags.acquire(key("a"), 256.seconds))
        assertNull(tags.acquire(key("a"), 257.seconds))
        assertEquals(0, tags.heldCount(), "nothing is left of it")
    }

    @Test
    fun rfc9175Section3_5_1AnUploadWhoseBlocksMayBeReplayedKeepsItForGood() = runTest {
        val tags = RequestTags()
        for (path in listOf("a", "b")) {
            tags.acquire(key(path), 0.seconds)
            tags.sendsReplayableBlocks(key(path))
        }
        tags.end("a", 1.seconds)
        tags.end("b", 1.seconds, isConcluded = true)

        assertNotNull(tags.acquire(key("a"), 1_000_000.seconds))
        assertNull(tags.acquire(key("b"), 2.seconds), "every block was answered")
    }

    @Test
    fun aKeyForgottenForAnotherHoldsAllUntilItsTimeIsOver() = runTest {
        val tags = RequestTags(maxHeld = 2)
        for ((path, end) in listOf("a" to 0, "b" to 10, "c" to 20)) {
            assertNull(tags.acquire(key(path), end.seconds))
            tags.end(path, end.seconds)
        }

        assertEquals(2, tags.heldCount())
        assertNotNull(tags.acquire(key("a"), 246.seconds), "forgotten, but not free")
        assertNotNull(tags.acquire(key("d"), 246.seconds), "nor does it know any more which key it was")
        assertNull(tags.acquire(key("a"), 247.seconds))
        assertNotNull(tags.acquire(key("b"), 247.seconds))
    }

    @Test
    fun keysWhoseTimeIsOverMakeRoomFirst() = runTest {
        val tags = RequestTags(maxHeld = 1)
        tags.acquire(key("a"), 0.seconds)
        tags.end("a", 0.seconds)
        tags.acquire(key("b"), 300.seconds)
        tags.end("b", 300.seconds)

        assertNull(tags.acquire(key("a"), 300.seconds))
        assertNull(tags.acquire(key("c"), 300.seconds))
        assertNotNull(tags.acquire(key("b"), 300.seconds))
    }
}
