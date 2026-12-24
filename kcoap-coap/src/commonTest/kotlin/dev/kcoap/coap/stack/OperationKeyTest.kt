package dev.kcoap.coap.stack

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.OptionSet
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class OperationKeyTest {
    private val peer = Endpoint.Udp("192.0.2.1", 5683)

    private fun request(code: CoapCode, body: String = "", options: OptionSet.Builder.() -> Unit = {}) = CoapMessage.request(code) {
        payload = body.encodeToByteArray()
        options {
            uriPath("r")
            options()
        }
    }

    private fun key(code: CoapCode, body: String = "", options: OptionSet.Builder.() -> Unit = {}) =
        OperationKey.of(peer, null, request(code, body, options))

    private fun assertSame(expected: OperationKey, actual: OperationKey) {
        assertEquals(expected, actual)
        assertEquals(expected.hashCode(), actual.hashCode())
    }

    @Test
    fun rfc7252Section5_4_2TheMethodAndEveryOptionButNoCacheKeyOnesAreInTheKey() {
        val get = key(CoapCode.GET)
        assertSame(get, get)
        assertSame(get, key(CoapCode.GET) { size1(5); size2(6); echo(byteArrayOf(1)) })
        assertNotEquals(get, key(CoapCode.POST))
        assertNotEquals(get, key(CoapCode.GET) { uriQuery("a=1") })
        assertNotEquals(get, key(CoapCode.GET) { accept(60) })
        assertNotEquals<Any>(get, "r")
    }

    @Test
    fun peersAndIdentitiesShareNothing() {
        val request = request(CoapCode.GET)
        assertNotEquals(OperationKey.of(peer, null, request), OperationKey.of(Endpoint.Udp("192.0.2.2", 5683), null, request))
        assertNotEquals(OperationKey.of(peer, null, request), OperationKey.of(peer, "alice", request))
        assertNotEquals(OperationKey.of(peer, "bob", request), OperationKey.of(peer, "alice", request))
        assertSame(OperationKey.of(peer, "alice", request), OperationKey.of(peer, "alice", request))
    }

    @Test
    fun rfc7959Section2_4TheOptionsThatSteerATransferAreNotInTheKey() {
        val get = key(CoapCode.GET)
        assertSame(get, key(CoapCode.GET) { block2(BlockOption(3, false, 2)); observe(0) })
        assertSame(get, key(CoapCode.GET) { qBlock2(BlockOption(3, false, 2)) })
        assertSame(get, key(CoapCode.GET) { noResponse(2) })
        val put = key(CoapCode.PUT)
        assertSame(put, key(CoapCode.PUT, "block") { block1(BlockOption(3, true, 2)) })
        assertSame(put, key(CoapCode.PUT, "block") { qBlock1(BlockOption(3, true, 2)) })
        assertNotEquals(put, key(CoapCode.PUT) { requestTag(byteArrayOf(1)) }, "RFC 9175 §3.3")
        assertNotEquals(put, key(CoapCode.PUT) { contentFormat(0) }, "RFC 7959 §2.3")
    }

    @Test
    fun rfc9177Section4_4ABodyIsFoundWhicheverETagsItsRequestNamed() {
        val plain = key(CoapCode.FETCH, "a") { accept(60) }
        val validating = key(CoapCode.FETCH, "a") {
            accept(60)
            etag(byteArrayOf(1)).etag(byteArrayOf(2))
        }
        assertNotEquals(plain, validating, "RFC 7252 §5.4.2: ETag is no NoCacheKey option")
        assertSame(plain, validating.withoutETags())
        assertSame(plain, plain.withoutETags())
        assertNotEquals(plain, key(CoapCode.FETCH, "b") { accept(60).etag(byteArrayOf(1)) }.withoutETags())
    }

    @Test
    fun rfc7959Section2_10IfNoneMatchOfAnUploadIsNotInTheKey() {
        assertSame(key(CoapCode.PUT), key(CoapCode.PUT) { ifNoneMatch() })
        assertSame(OperationKey.ofUpload(peer, request(CoapCode.PUT, "a")), OperationKey.ofUpload(peer, request(CoapCode.PUT, "a") { ifNoneMatch() }))
        assertNotEquals(key(CoapCode.GET), key(CoapCode.GET) { ifNoneMatch() }, "a GET is never uploaded")
        for (qBlock in listOf<OptionSet.Builder.() -> Unit>({ qBlock1(BlockOption(1, true, 2)) }, { qBlock2(BlockOption(1, true, 2)) })) {
            assertNotEquals(key(CoapCode.PUT, options = qBlock), key(CoapCode.PUT) { qBlock(); ifNoneMatch() }, "RFC 9177 §4.3")
        }
    }

    @Test
    fun rfc8132Section2TheBodyOfAFetchIsInTheKey() {
        assertSame(key(CoapCode.FETCH, "a"), key(CoapCode.FETCH, "a"))
        assertNotEquals(key(CoapCode.FETCH, "a"), key(CoapCode.FETCH, "b"))
        assertNotEquals(key(CoapCode.FETCH, "a"), key(CoapCode.FETCH))
        assertSame(key(CoapCode.POST, "a"), key(CoapCode.POST, "b"))
    }

    @Test
    fun rfc7959Section2_7ABlockOfAFetchBodyIsNotTheBody() {
        val followUp = key(CoapCode.FETCH) { requestTag(byteArrayOf(1)) }
        for (body in listOf("first", "last")) {
            assertSame(followUp, key(CoapCode.FETCH, body) { requestTag(byteArrayOf(1)); block1(BlockOption(0, true, 2)) })
            assertSame(followUp, key(CoapCode.FETCH, body) { requestTag(byteArrayOf(1)); qBlock1(BlockOption(0, true, 2)) })
        }
    }

    @Test
    fun rfc9175Section3_5_2UploadsOfDifferentBodiesNeedDifferentTags() {
        val first = OperationKey.ofUpload(peer, request(CoapCode.FETCH, "a"))
        assertSame(first, OperationKey.ofUpload(peer, request(CoapCode.FETCH, "b")))
        assertSame(first, key(CoapCode.FETCH, "b") { block1(BlockOption(1, false, 2)) })
        assertNotEquals(first, OperationKey.ofUpload(peer, request(CoapCode.POST, "a")))
    }

    @Test
    fun rfc9177Figure12AFollowUpMayLeaveOutTheTagAndTheBody() {
        val bare = key(CoapCode.FETCH)
        assertTrue(bare.mayContinue(key(CoapCode.FETCH, "a")))
        assertTrue(bare.mayContinue(key(CoapCode.FETCH) { requestTag(byteArrayOf(1)) }))
        assertTrue(bare.mayContinue(bare))
        assertFalse(bare.mayContinue(key(CoapCode.GET)))
        assertFalse(bare.mayContinue(key(CoapCode.FETCH, "a") { uriQuery("q") }))
        assertFalse(bare.mayContinue(OperationKey.of(peer, "alice", request(CoapCode.FETCH, "a"))))
        assertFalse(bare.mayContinue(OperationKey.of(Endpoint.Udp("192.0.2.2", 5683), null, request(CoapCode.FETCH, "a"))))
        assertFalse(key(CoapCode.FETCH, "b").mayContinue(key(CoapCode.FETCH, "a")), "a body it does have must be the same")
    }

    @Test
    fun rfc9175Section3_3AFollowUpThatKeepsTheTagContinuesOnlyWhatHasIt() {
        fun tagged(tag: Int, body: String = "") = key(CoapCode.FETCH, body) { requestTag(byteArrayOf(tag.toByte())) }
        val followUp = tagged(1)
        assertTrue(followUp.mayContinue(tagged(1, "a")), "libcoap tags every request and leaves out the body")
        assertFalse(followUp.mayContinue(tagged(2, "a")))
        assertFalse(followUp.mayContinue(key(CoapCode.FETCH, "a")))
        assertFalse(tagged(1, "b").mayContinue(tagged(1, "a")))
    }

    @Test
    fun theTextNamesNoOptionValueAndNoBody() {
        val text = key(CoapCode.FETCH, "secret") { uriQuery("token=1") }.toString()
        assertFalse("secret" in text || "token" in text, text)
        assertTrue("6 bytes" in text && "0 bytes" in key(CoapCode.GET).toString(), text)
    }
}
