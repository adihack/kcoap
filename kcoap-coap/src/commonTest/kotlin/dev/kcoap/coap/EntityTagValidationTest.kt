package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.test.runTest

/** The server answers a GET or FETCH that names the ETag of what it would send with 2.03 Valid (RFC 7252 §5.10.6.2). */
class EntityTagValidationTest {
    private val v1 = byteArrayOf(1)
    private val v2 = byteArrayOf(2, 2)
    private val large = Random(5).nextBytes(3000)

    /** Everything is served, so that no answer is held back for its size. */
    private val config = CoapServerConfig(amplification = AmplificationPolicy.OFF)

    /** An observable resource with a version as its ETag. */
    private class Versioned(var version: Int = 1, private val body: ByteArray = "state".encodeToByteArray()) : ObservableResource("r") {
        var format = ContentFormat.TEXT_PLAIN

        override suspend fun handleGet(context: RequestContext): CoapResponse =
            CoapResponse.content(body, format).withOptions {
                etag(byteArrayOf(version.toByte()))
                maxAge(30)
            }

        fun change(version: Int) {
            this.version = version
            notifyObservers()
        }
    }

    private suspend fun StackFixture.serving(config: CoapServerConfig = this@EntityTagValidationTest.config, response: CoapResponse): CoapServer =
        server(config) { resource("r") { get { response } } }

    private fun assertValid(response: CoapMessage, etag: ByteArray) {
        assertEquals(CoapCode.VALID, response.code)
        assertContentEquals(etag, response.options.etags.single())
        assertEquals(0, response.payloadSize, "RFC 7252 §5.9.1.3: a 2.03 must not include a payload")
        assertNull(response.options.contentFormat, "there is no body to describe")
        assertNull(response.options.size2)
        assertNull(response.options.block2)
    }

    @Test
    fun rfc7252Section5_10_6_2AMatchingETagGets203WithoutPayload() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(config) { add(Versioned()) }
        val raw = RawClient.of(fixture, server)

        val valid = raw.ask(CoapCode.GET, "r") { etag(v1) }

        assertValid(valid, v1)
        assertEquals(30, valid.options.maxAge, "the client keeps what it has for as long again")
        assertEquals(CoapCode.CONTENT, raw.ask(CoapCode.GET, "r").code, "without an ETag there is nothing to validate")
    }

    @Test
    fun oneOfSeveralETagsMatches() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.serving(response = CoapResponse.content("x").withOptions { etag(v2) })
        val raw = RawClient.of(fixture, server)

        assertValid(raw.ask(CoapCode.GET, "r") { etag(v1).etag(v2).etag(byteArrayOf(3)) }, v2)
    }

    @Test
    fun anotherETagGetsTheBody() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.serving(response = CoapResponse.content("x").withOptions { etag(v2) })
        val raw = RawClient.of(fixture, server)

        val response = raw.ask(CoapCode.GET, "r") { etag(v1) }

        assertEquals(CoapCode.CONTENT, response.code)
        assertEquals("x", response.payloadAsText())
        assertContentEquals(v2, response.options.etags.single())
    }

    @Test
    fun aHandlersOwn203PassesUnchanged() = runTest {
        val fixture = StackFixture(this)
        val own = CoapResponse(CoapCode.VALID, OptionSet.build { etag(v2).maxAge(7) })
        val raw = RawClient.of(fixture, fixture.serving(response = own))

        val response = raw.ask(CoapCode.GET, "r") { etag(v1) }

        assertEquals(own, CoapResponse.from(response))
        assertEquals(own, CoapResponse.from(raw.ask(CoapCode.GET, "r") { block2(BlockOption(0, false, 2)) }), "nor is it cut in blocks")
    }

    @Test
    fun aResponseWithSeveralETagsIsNotValidated() = runTest {
        val fixture = StackFixture(this)
        val raw = RawClient.of(fixture, fixture.serving(response = CoapResponse.content("x").withOptions { etag(v1).etag(v2) }))

        assertEquals(CoapCode.CONTENT, raw.ask(CoapCode.GET, "r") { etag(v1) }.code)
    }

    @Test
    fun errorsAndPostsAreNeverValidated() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(config) {
            resource("gone") { get { CoapResponse.error(CoapCode.NOT_FOUND).withOptions { etag(v1) } } }
            resource("r") { post { CoapResponse.content("done").withOptions { etag(v1) } } }
        }
        val raw = RawClient.of(fixture, server)

        assertEquals(CoapCode.NOT_FOUND, raw.ask(CoapCode.GET, "gone") { etag(v1) }.code)
        val posted = raw.ask(CoapCode.POST, "r") { etag(v1) }
        assertEquals(CoapCode.CONTENT to "done", posted.code to posted.payloadAsText())
    }

    @Test
    fun rfc8132Section2_3_2AFetchIsValidated() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(config) {
            resource("r") { fetch { CoapResponse.content("about ${payloadAsText()}").withOptions { etag(payload) } } }
        }
        val raw = RawClient.of(fixture, server)

        suspend fun ask(query: ByteArray) = raw.ask(CoapCode.FETCH, "r", query) {
            formatFor(CoapCode.FETCH)
            etag(v1)
        }
        assertValid(ask(v1), v1)
        assertEquals(CoapCode.CONTENT, ask(v2).code)
    }

    @Test
    fun anEarlyBlock2RequestGetsAPlain203() = runTest {
        val fixture = StackFixture(this)
        val raw = RawClient.of(fixture, fixture.server(config) { add(Versioned(body = large)) })

        val valid = raw.ask(CoapCode.GET, "r") { etag(v1).block2(BlockOption(0, false, 2)) }

        assertValid(valid, v1)
    }

    @Test
    fun aLaterBlockIsSentAsABlock() = runTest {
        val fixture = StackFixture(this)
        val raw = RawClient.of(fixture, fixture.server(config) { add(Versioned(body = large)) })

        // The representation is not kept, as no block 0 was asked for: the handler runs for this block.
        val block = raw.ask(CoapCode.GET, "r") { etag(v1).block2(BlockOption(2, false, 2)) }

        assertEquals(CoapCode.CONTENT, block.code)
        assertEquals(2L, block.options.block2?.number)
        assertContentEquals(large.copyOfRange(128, 192), block.payload)
    }

    @Test
    fun aLargeBodyWithoutETagIsValidatedByTheDerivedOne() = runTest {
        val fixture = StackFixture(this)
        val raw = RawClient.of(fixture, fixture.serving(response = CoapResponse.content(large, ContentFormat.OCTET_STREAM)))

        val first = raw.ask(CoapCode.GET, "r")
        val etag = first.options.etags.single()

        assertEquals(true, first.options.block2?.more)
        assertValid(raw.ask(CoapCode.GET, "r") { etag(etag) }, etag)
    }

    @Test
    fun aSmallBodyGetsItsDerivedETagOnlyWhenTheClientValidates() = runTest {
        val fixture = StackFixture(this)
        val raw = RawClient.of(fixture, fixture.serving(response = CoapResponse.content("x")))

        assertEquals(emptyList(), raw.ask(CoapCode.GET, "r").options.etags, "9 bytes less for the clients that never ask")
        val mismatch = raw.ask(CoapCode.GET, "r") { etag(v1) }
        assertEquals(CoapCode.CONTENT to "x", mismatch.code to mismatch.payloadAsText())
        val etag = mismatch.options.etags.single()

        assertValid(raw.ask(CoapCode.GET, "r") { etag(etag) }, etag)
    }

    @Test
    fun etagOfIsWhatTheServerCompares() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(config) {
            resource("tagged") {
                get {
                    val body = "x".encodeToByteArray()
                    CoapResponse.content(body, ContentFormat.CBOR).withOptions { etag(etagOf(body, ContentFormat.CBOR)) }
                }
            }
            resource("plain") { get { CoapResponse.content("x".encodeToByteArray(), ContentFormat.CBOR) } }
        }
        val raw = RawClient.of(fixture, server)

        val etag = raw.ask(CoapCode.GET, "tagged").options.etags.single()

        assertValid(raw.ask(CoapCode.GET, "tagged") { etag(etag) }, etag)
        assertValid(raw.ask(CoapCode.GET, "plain") { etag(etag) }, etag)
    }

    @Test
    fun rfc7641Section4_3_2ANotificationBecomes203() = runTest {
        val fixture = StackFixture(this)
        val resource = Versioned()
        val server = fixture.server(config) { add(resource) }
        val client = fixture.client()

        val received = async { client.observe(fixture.uri(server, "/r")) { options { etag(v1) } }.take(3).toList() }
        delay(1.seconds)
        assertEquals(1, resource.observerCount, "a 2.03 registers an observer like any 2.xx (RFC 7641 §4.1)")
        resource.change(2)
        delay(1.seconds)
        resource.change(1)

        val codes = received.await().map { it.code }
        assertEquals(listOf(CoapCode.VALID, CoapCode.CONTENT, CoapCode.VALID), codes)
        val notifications = fixture.traffic.mapNotNull { it.message }.filter { it.isResponse && it.options.observe != null }
        assertEquals(3, notifications.size, "each has an Observe option (RFC 7641 §4.2)")
        assertValid(notifications.last(), v1)
        assertEquals(30, notifications.last().options.maxAge)
    }

    @Test
    fun aRegistrationWithQBlockIsValidatedButItsNotificationsAreBodies() = runTest {
        val fixture = StackFixture(this)
        val resource = Versioned()
        val server = fixture.server(CoapServerConfig(amplification = AmplificationPolicy.OFF, qBlock = QBlockServerConfig(isEnabled = true))) {
            add(resource)
        }
        val client = fixture.client(CoapClientConfig { qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED) })

        val received = async { client.observe(fixture.uri(server, "/r")) { options { etag(v1) } }.take(2).toList() }
        delay(1.seconds)
        assertEquals(1, resource.observerCount)
        resource.change(1)

        assertEquals(listOf(CoapCode.VALID, CoapCode.CONTENT), received.await().map { it.code })
    }

    /**
     * RFC 7641 §4.2: a 2.03 in place of the registration's representation leaves its Content-Format out, but the
     * notifications keep to that format all the same, since the client has the representation (§3.2).
     */
    @Test
    fun rfc7641Section4_2AChangedFormatEndsAnObservationThatWasValidated() = runTest {
        val qBlock = CoapServerConfig(amplification = AmplificationPolicy.OFF, qBlock = QBlockServerConfig(isEnabled = true))
        val clients = listOf(
            config to CoapClientConfig {},
            qBlock to CoapClientConfig { this.qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED) },
        )
        for ((serverConfig, clientConfig) in clients) {
            val fixture = StackFixture(this)
            val resource = Versioned()
            val server = fixture.server(serverConfig) { add(resource) }
            val client = fixture.client(clientConfig)

            val received = async { client.observe(fixture.uri(server, "/r")) { options { etag(v1) } }.take(2).toList() }
            delay(1.seconds)
            assertEquals(1, resource.observerCount)
            resource.format = ContentFormat.CBOR
            resource.change(2)

            assertEquals(listOf(CoapCode.VALID, CoapCode.NOT_ACCEPTABLE), received.await().map { it.code })
            assertEquals(0, resource.observerCount)
        }
    }

    @Test
    fun anUnauthorizedPeerGets401NotA203() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(config) {
            resource("r") {
                access = AccessPolicy { false }
                get { CoapResponse.content("x").withOptions { etag(v1) } }
            }
            resource("open") { get { CoapResponse.content("x").withOptions { etag(v1) } } }
        }
        val raw = RawClient.of(fixture, server)

        assertEquals(CoapCode.UNAUTHORIZED, raw.ask(CoapCode.GET, "r") { etag(v1) }.code, "or the answer would tell which ETag is right")
        assertEquals(CoapCode.VALID, raw.ask(CoapCode.GET, "open") { etag(v1) }.code)
    }

    @Test
    fun acceptIsCheckedFirst() = runTest {
        val fixture = StackFixture(this)
        val raw = RawClient.of(fixture, fixture.server(config) { add(Versioned()) })

        val refused = raw.ask(CoapCode.GET, "r") { etag(v1).accept(ContentFormat.CBOR) }

        assertEquals(CoapCode.NOT_ACCEPTABLE, refused.code)
        assertValid(raw.ask(CoapCode.GET, "r") { etag(v1).accept(ContentFormat.TEXT_PLAIN) }, v1)
    }
}
