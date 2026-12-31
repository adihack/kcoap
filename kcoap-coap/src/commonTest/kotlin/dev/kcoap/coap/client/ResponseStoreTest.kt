package dev.kcoap.coap.client

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.stack.OperationKey
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.time.Duration
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.test.runTest

/** The rules of RFC 7252 §5.6 on a clock the test sets; the client that uses the store is in ResponseCacheTest. */
class ResponseStoreTest {
    private var time = Duration.ZERO
    private val peer = Endpoint.Udp("192.0.2.1", 5683)
    private val other = Endpoint.Udp("192.0.2.2", 5683)
    private val v1 = byteArrayOf(1)
    private val v2 = byteArrayOf(2)

    private fun store(maxEntries: Int = 8, maxBytes: Int = 1 shl 20) = ResponseStore(ResponseCacheConfig(maxEntries, maxBytes)) { time }

    private fun key(path: String = "r", peer: Endpoint = this.peer, options: OptionSet.Builder.() -> Unit = {}) =
        OperationKey.of(peer, null, CoapMessage.request(CoapCode.GET) { options { uriPath(path).options() } })

    private fun content(body: String = "x", maxAge: Long? = null, etag: ByteArray? = null, options: OptionSet.Builder.() -> Unit = {}) =
        CoapResponse.content(body).withOptions {
            maxAge?.let { maxAge(it) }
            etag?.let { etag(it) }
            options()
        }

    private fun valid(etag: ByteArray?, options: OptionSet.Builder.() -> Unit = {}) = CoapResponse(
        CoapCode.VALID,
        OptionSet.build {
            etag?.let { etag(it) }
            options()
        },
    )

    private suspend fun ResponseStore.miss(key: OperationKey, mayServe: Boolean = true) =
        assertIs<ResponseStore.Lookup.Miss>(begin(key, mayServe)).fill

    private suspend fun ResponseStore.put(key: OperationKey, response: CoapResponse, isTrusted: Boolean = true) {
        val fill = miss(key, mayServe = false)
        assertNotNull(complete(fill, response, isTrusted))
        end(fill)
    }

    /** What a hit gives, or null for a miss. */
    private suspend fun ResponseStore.get(key: OperationKey): CoapResponse? = when (val lookup = begin(key, true)) {
        is ResponseStore.Lookup.Hit -> lookup.response
        is ResponseStore.Lookup.Miss -> null.also { end(lookup.fill) }
    }

    @Test
    fun rfc7252Section5_6_1AResponseIsFreshUntilItIsOlderThanItsMaxAge() = runTest {
        val store = store()
        store.put(key(), content(maxAge = 10))

        assertEquals(10, store.get(key())?.options?.maxAge)
        time = 3.5.seconds
        assertEquals(6, store.get(key())?.options?.maxAge, "the whole seconds left, so a further cache keeps it no longer")
        time = 10.seconds
        assertEquals(0, store.get(key())?.options?.maxAge)
        time += 1.nanoseconds
        assertNull(store.get(key()))
    }

    @Test
    fun rfc7252Section5_10_5WithoutMaxAgeAResponseIsFreshFor60Seconds() = runTest {
        val store = store()
        store.put(key(), content())

        time = 60.seconds
        assertEquals("x", store.get(key())?.payloadAsText())
        time += 1.nanoseconds
        assertNull(store.get(key()))
    }

    @Test
    fun rfc7252Section5_6_1MaxAge0IsNeverKept() = runTest {
        val store = store()
        store.put(key(), content(maxAge = 1))
        assertNotNull(store.get(key()))

        store.put(key(), content(maxAge = 0, etag = v1))

        assertEquals(0, store.sizes().entries, "it takes the place of the one before")
        assertEquals(0, store.sizes().bytes)
    }

    @Test
    fun aResponseThatCameTooLateIsKeptOnlyForItsETag() = runTest {
        val store = store()
        for ((path, etag) in listOf("a" to null, "b" to v1)) {
            val fill = store.miss(key(path))
            time += 11.seconds
            store.complete(fill, content(maxAge = 10, etag = etag), isTrusted = true)
            store.end(fill)
        }

        assertNull(store.miss(key("a")).validating)
        assertContentEquals(v1, store.miss(key("b")).validating?.etag, "it counts from when it was asked for")
        assertEquals(1, store.sizes().entries)
    }

    @Test
    fun theResponseUsedLongestAgoGoesFirst() = runTest {
        val store = store(maxEntries = 2)
        store.put(key("a"), content())
        store.put(key("b"), content())
        assertNotNull(store.get(key("a")))

        store.put(key("c"), content())

        assertNull(store.get(key("b")))
        assertNotNull(store.get(key("a")))
        assertNotNull(store.get(key("c")))
    }

    @Test
    fun theBytesAreBounded() = runTest {
        val store = store(maxBytes = 3000)
        store.put(key("a"), content("a".repeat(1000)))
        store.put(key("b"), content("b".repeat(1000)))
        assertEquals(2, store.sizes().entries)

        store.put(key("c"), content("c".repeat(1000)))
        assertNull(store.get(key("a")), "with their options and bookkeeping three do not fit")
        assertEquals(2, store.sizes().entries)

        store.put(key("b"), content("b".repeat(3000)))
        assertNull(store.get(key("b")), "larger than the whole cache")
        assertNotNull(store.get(key("c")), "which is no reason to drop the others")
    }

    @Test
    fun optionsAndAFetchBodyCountToo() = runTest {
        val store = store()
        store.put(key(), content())
        val small = store.sizes().bytes
        store.clear()
        assertEquals(0, store.sizes().bytes)

        store.put(key { uriQuery("q".repeat(100)) }, content { add(65000, ByteArray(200)) })
        assertEquals(small + 100 + 200 + 2 * 16, store.sizes().bytes)

        store.clear()
        val fetch = CoapMessage.request(CoapCode.FETCH) {
            payload = ByteArray(500)
            options { uriPath("r") }
        }
        store.put(OperationKey.of(peer, null, fetch), content())
        assertEquals(small + 500, store.sizes().bytes)
    }

    @Test
    fun theLaterRequestWinsWhateverOrderTheResponsesComeIn() = runTest {
        val store = store()
        val first = store.miss(key())
        time = 1.seconds
        val second = store.miss(key())

        store.complete(second, content("new"), isTrusted = true)
        assertEquals("old", store.complete(first, content("old"), isTrusted = true)?.payloadAsText(), "its caller still gets it")
        assertEquals("new", store.get(key())?.payloadAsText())

        store.complete(first, CoapResponse(CoapCode.NOT_FOUND), isTrusted = true)
        assertEquals("new", store.get(key())?.payloadAsText(), "nor does an older error say anything about it")
    }

    @Test
    fun anErrorMakesWhatIsKeptDoubtful() = runTest {
        val store = store()
        store.put(key("a"), content())
        store.put(key("b"), content(etag = v1))
        assertNotNull(store.get(key("a")))
        assertNotNull(store.get(key("b")))

        store.put(key("a"), CoapResponse(CoapCode.NOT_FOUND))
        store.put(key("b"), CoapResponse(CoapCode.SERVICE_UNAVAILABLE))

        assertNull(store.get(key("a")))
        assertNull(store.get(key("b")))
        assertContentEquals(v1, store.miss(key("b")).validating?.etag, "one with an ETag can be validated")
        assertEquals(1, store.sizes().entries)
    }

    @Test
    fun onlyTrustedResponsesChangeWhatIsStored() = runTest {
        val store = store()
        store.put(key(), content("mine", etag = v1))

        store.put(key(), content("theirs", etag = v2), isTrusted = false)
        store.put(key(), CoapResponse(CoapCode.NOT_FOUND), isTrusted = false)
        store.put(key(), valid(v2), isTrusted = false)
        assertEquals("mine", store.get(key())?.payloadAsText())

        time = 61.seconds
        val fill = store.miss(key())
        assertNull(store.complete(fill, valid(v1), isTrusted = false), "a 2.03 from elsewhere validates nothing")
        assertContentEquals(v1, store.miss(key()).validating?.etag)
    }

    @Test
    fun rfc7252Section5_9_1_3A203ReplacesTheSafeToForwardOptionsItCarries() = runTest {
        val store = store()
        // 65000 is safe to forward, 65002 is not (RFC 7252 §5.4.2).
        store.put(
            key(),
            content(maxAge = 5, etag = v1) {
                add(65000, byteArrayOf(1)).add(65000, byteArrayOf(2)).add(65002, byteArrayOf(3)).add(65004, byteArrayOf(4))
            },
        )
        time = 6.seconds
        val fill = store.miss(key())
        time = 8.seconds

        val updated = assertNotNull(
            store.complete(fill, valid(v1) { maxAge(30).add(65000, byteArrayOf(9)).add(65002, byteArrayOf(9)) }, isTrusted = true),
        )

        assertEquals(CoapCode.CONTENT to "x", updated.code to updated.payloadAsText())
        assertEquals(28, updated.options.maxAge, "30 seconds from the request on")
        val hit = assertNotNull(store.get(key()))
        assertEquals(updated, hit)
        assertEquals(listOf<Byte>(9), hit.options.all(65000).map { it.value.single() })
        assertEquals(listOf<Byte>(3), hit.options.all(65002).map { it.value.single() })
        assertEquals(listOf<Byte>(4), hit.options.all(65004).map { it.value.single() })
        assertEquals(ContentFormat.TEXT_PLAIN, hit.contentFormat)
        assertContentEquals(v1, hit.options.etags.single())
        time = 36.seconds
        assertNotNull(store.get(key()))
        time = 37.seconds
        assertNull(store.get(key()))
    }

    @Test
    fun aForeign203SendsTheCallerBackForTheBody() = runTest {
        val store = store()
        for (tag in listOf(v2, null)) {
            store.put(key(), content(etag = v1, maxAge = 5))
            time += 6.seconds
            val fill = store.miss(key())
            assertNotNull(fill.validating)

            assertNull(store.complete(fill, valid(tag), isTrusted = true))
            assertEquals(0, store.sizes().entries, "the server has something else now")
        }
    }

    @Test
    fun a203ToAnETagOfTheCallersOwnIsTheCallers() = runTest {
        val store = store()
        store.put(key(), content(etag = v1, maxAge = 5))
        time = 4.seconds

        val own = valid(v1) { maxAge(20) }
        val fill = store.miss(key(), mayServe = false)
        assertSame(own, store.complete(fill, own, isTrusted = true))
        time = 24.seconds
        assertNotNull(store.get(key()), "it says the same about what is kept")

        store.put(key(), valid(v2))
        assertNull(store.get(key()), "and that another representation is the current one")
        assertContentEquals(v1, store.miss(key()).validating?.etag)
    }

    @Test
    fun observeAndEchoAreNotKept() = runTest {
        val store = store()
        store.put(key(), content(etag = v1) { observe(5).echo(byteArrayOf(1)) })

        val hit = assertNotNull(store.get(key()))

        assertNull(hit.options.observe)
        assertNull(hit.options.echo)
        assertContentEquals(v1, hit.options.etags.single())
    }

    @Test
    fun rfc7252Section5_9_1_1InvalidationMarksEveryResponseOfThePath() = runTest {
        val store = store()
        val keys = mapOf(
            "same" to key(),
            "query" to key { uriQuery("a=1") },
            "accept" to key { accept(60) },
            "path" to key("other"),
            "peer" to key(peer = other),
        )
        keys.values.forEach { store.put(it, content()) }
        keys.values.forEach { assertNotNull(store.get(it)) }

        store.invalidate(peer, null, listOf("r"))

        assertEquals(setOf("path", "peer"), keys.filter { store.get(it.value) != null }.keys)
        assertEquals(2, store.sizes().entries, "without an ETag there is nothing to validate")
    }

    @Test
    fun oneNameAtTwoAddressesIsOneHost() = runTest {
        val store = store()
        val here = key { uriHost("example.org") }
        val there = key(peer = other) { uriHost("example.org") }
        val neighbour = key(peer = other) { uriHost("example.com") }
        listOf(here, there, neighbour).forEach { store.put(it, content()) }

        store.invalidate(peer, "example.org", listOf("r"))

        assertNull(store.get(here))
        assertNull(store.get(there))
        assertNotNull(store.get(neighbour))
    }

    @Test
    fun anInvalidatedResponseWithAnETagWaitsForItsValidation() = runTest {
        val store = store()
        store.put(key(), content(etag = v1))
        store.invalidate(peer, null, listOf("r"))

        val fill = store.miss(key())
        assertContentEquals(v1, fill.validating?.etag)
        store.complete(fill, valid(v1), isTrusted = true)

        assertEquals("x", store.get(key())?.payloadAsText(), "the server said it is current")
    }

    @Test
    fun aRequestUnderWayDuringAnInvalidationIsNotKept() = runTest {
        val store = store()
        val spoiled = store.miss(key())
        store.invalidate(peer, null, listOf("r"))
        val later = store.miss(key())

        store.complete(spoiled, content("before"), isTrusted = true)
        assertNull(store.get(key()))
        store.complete(later, content("after"), isTrusted = true)
        assertEquals("after", store.get(key())?.payloadAsText())
    }

    @Test
    fun aValidationSpoiledMeanwhileStillAnswersItsCaller() = runTest {
        val store = store()
        store.put(key(), content(etag = v1, maxAge = 5))
        time = 6.seconds
        val fill = store.miss(key())
        store.clear()
        assertEquals(0, store.sizes().entries)

        val updated = store.complete(fill, valid(v1), isTrusted = true)

        assertEquals("x", updated?.payloadAsText(), "the fill holds the body the 2.03 is about")
        assertNull(store.get(key()), "but what was forgotten stays so")
    }

    @Test
    fun endedFillsAreForgotten() = runTest {
        val store = store()
        val fill = store.miss(key())
        assertEquals(1, store.sizes().fills)
        store.end(fill)
        assertEquals(0, store.sizes().fills)
    }

    @Test
    fun theConfigurationIsChecked() {
        assertFailsWith<IllegalArgumentException> { ResponseCacheConfig(maxEntries = 0) }
        assertFailsWith<IllegalArgumentException> { ResponseCacheConfig(maxBytes = 0) }
        assertEquals("ResponseCacheConfig(maxEntries=256, maxBytes=4194304)", ResponseCacheConfig().toString())
    }
}
