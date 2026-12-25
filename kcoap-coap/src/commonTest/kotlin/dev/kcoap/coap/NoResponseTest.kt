package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.testkit.DatagramFate
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.DatagramEvent
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest

/**
 * Requests that want no response (RFC 7967 §2.1): "When No-Response is used with value 26 in a request, the client
 * endpoint SHOULD cease listening to response(s) to the particular request."
 */
class NoResponseTest {
    private val taken = mutableListOf<String>()

    private suspend fun StackFixture.sensor(config: CoapServerConfig = CoapServerConfig()) = server(config) {
        resource("r") {
            post {
                taken += payload.decodeToString()
                CoapResponse.changed()
            }
        }
    }

    private fun post(
        uri: String,
        body: String,
        confirmable: Boolean = true,
        more: OptionSet.Builder.() -> Unit = {},
    ): CoapRequest = CoapRequest.Builder(CoapCode.POST, CoapUri.parse(uri)).apply {
        payload = body.encodeToByteArray()
        isConfirmable = confirmable
        options(more)
    }.build()

    @Test
    fun rfc7967Section2_1AConfirmableRequestIsDoneWhenItIsAcknowledged() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.sensor()
        val client = fixture.client()
        val start = fixture.now

        assertNull(client.send(post(fixture.uri(server, "/r"), "21.5")))

        assertTrue(fixture.now - start < 1.seconds, "it did not wait for a timeout: ${fixture.now - start}")
        assertEquals(listOf("21.5"), taken)
        assertEquals(26, fixture.sentBy(client.endpoint).single().options.noResponse)
        assertEquals(CoapCode.EMPTY, fixture.sentBy(server.endpoint).single().code)
        assertEquals(0, client.endpoint.exchangeCount())
    }

    @Test
    fun rfc7967Section2_1ANonConfirmableRequestIsDoneWhenItWentOut() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.sensor()
        val client = fixture.client()
        val start = fixture.now

        assertNull(client.send(post(fixture.uri(server, "/r"), "21.5", confirmable = false)))

        assertEquals(0.seconds, fixture.now - start)
        assertEquals(0, client.endpoint.exchangeCount())
        delay(1.seconds)
        assertEquals(listOf("21.5"), taken)
        assertEquals(emptyList(), fixture.sentBy(server.endpoint))
    }

    @Test
    fun rfc7252Section4_7UnansweredNonConfirmableRequestsFollowEachOtherAtProbingRate() = runTest {
        // "an endpoint does not exceed an average data rate of PROBING_RATE in sending to another endpoint that does
        // not respond."
        val fixture = StackFixture(this)
        val server = fixture.sensor()
        val client = fixture.client()
        val uri = fixture.uri(server, "/r")
        client.send(post(uri, "1", confirmable = false))
        val size = UdpMessageCodec.encode(fixture.sentBy(client.endpoint).single()).size

        client.send(post(uri, "2", confirmable = false))

        val sent = fixture.traffic.filter { it.from == fixture.address(client.endpoint) }.map { it.at }
        assertEquals(size.seconds, sent[1] - sent[0], "$size bytes at 1 byte per second")
        assertEquals(sent[1], fixture.now, "send() returns when it went out, not when it was queued")
    }

    @Test
    fun rfc7252Section4_7ACancelledOneThatWaitsForItsTurnIsNeverSent() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.sensor()
        val client = fixture.client()
        val uri = fixture.uri(server, "/r")
        client.send(post(uri, "1", confirmable = false))
        val waiting = launch { client.send(post(uri, "2", confirmable = false)) }
        delay(1.seconds)

        waiting.cancel()
        delay(200.seconds)

        assertEquals(listOf("1"), taken)
        assertEquals(0, client.endpoint.exchangeCount())
    }

    @Test
    fun aServerThatDoesNotKnowTheOptionStillAnswersInItsAck() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        fixture.scripted(transport) { request -> CoapMessage.response(request, CoapCode.CHANGED) }

        assertEquals(CoapCode.CHANGED, fixture.client().send(post(transport.uri(), "21.5"))?.code)
    }

    @Test
    fun aSeparateResponseAfterTheAckFindsNobody() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        val client = fixture.client()
        val sending = async { client.send(post(transport.uri(), "21.5")) }
        val received = transport.receive() as DatagramEvent.Received
        val request = UdpMessageCodec.decode(received.datagram)
        transport.send(received.from, UdpMessageCodec.encode(CoapMessage.empty(CoapMessageType.ACK, request.messageId)))

        assertNull(sending.await())
        val late = CoapMessage.build {
            type = CoapMessageType.CON
            code = CoapCode.CHANGED
            messageId = 77
            token = request.token
        }
        transport.send(received.from, UdpMessageCodec.encode(late))

        val answer = UdpMessageCodec.decode((transport.receive() as DatagramEvent.Received).datagram)
        assertEquals(CoapMessageType.RST to 77, answer.type to answer.messageId)
    }

    @Test
    fun aRequestThatNeverArrivedStillFails() = runTest {
        val fixture = StackFixture(this)
        val client = fixture.client()
        val lost = assertFailsWith<CoapException> { client.send(post("coap://127.0.0.1:9/nobody", "21.5")) }
        assertEquals(CoapException.Reason.TRANSMISSION_TIMEOUT, lost.reason)

        val plain = fixture.endpoint().also { it.attach() }
        val address = fixture.address(plain)
        val nobody = "coap://${address.host}:${address.port}/x"
        val rejected = assertFailsWith<CoapException> { client.send(post(nobody, "21.5")) }
        assertEquals(CoapException.Reason.RESET, rejected.reason)
    }

    @Test
    fun theRequestTimeoutEndsTheWaitForTheAck() = runTest {
        val fixture = StackFixture(this)
        val client = fixture.client(CoapClientConfig { requestTimeout = 3.seconds })
        val start = fixture.now

        val error = assertFailsWith<CoapException> { client.send(post("coap://127.0.0.1:9/nobody", "21.5")) }

        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT to 3.seconds, error.reason to fixture.now - start)
        val sent = fixture.traffic.size
        delay(100.seconds)
        assertEquals(sent, fixture.traffic.size, "nothing is sent again after that")
        assertEquals(0, client.endpoint.exchangeCount())
    }

    @Test
    fun onlyTheLastBlockOfAnUploadGoesUnanswered() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.sensor(CoapServerConfig(maxBlockSize = 64))
        val client = fixture.client(CoapClientConfig { preferredBlockSize = 64 })
        val body = "0123456789".repeat(30)
        val start = fixture.now

        assertNull(client.send(post(fixture.uri(server, "/r"), body)))

        assertEquals(listOf(body), taken)
        assertTrue(fixture.now - start < 2.seconds, "${fixture.now - start}")
        assertEquals(listOf(null, null, null, null, 26), fixture.sentBy(client.endpoint).map { it.options.noResponse })
    }

    @Test
    fun rfc9175Section3_5_1TheNextUploadHasARequestTagSinceNoResponseEndedThisOne() = runTest {
        // An operation has concluded with a "response message matching the request (an empty Acknowledgement (ACK) is
        // insufficient)", and until then the next one must not go without the option as well.
        val fixture = StackFixture(this)
        val server = fixture.sensor(CoapServerConfig(maxBlockSize = 64))
        val client = fixture.client(CoapClientConfig { preferredBlockSize = 64 })
        val uri = fixture.uri(server, "/r")

        client.send(post(uri, "a".repeat(100)))
        client.send(post(uri, "b".repeat(100)))
        delay(client.endpoint.parameters.exchangeLifetime)
        client.send(post(uri, "c".repeat(100)))

        assertEquals(listOf("a", "b", "c").map { it.repeat(100) }, taken)
        assertEquals(
            listOf(0, 0, 1, 1, 0, 0),
            fixture.sentBy(client.endpoint).map { it.options.requestTags.size },
        )
    }

    @Test
    fun aRefusedBlockIsAnswered() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.sensor(CoapServerConfig(maxBlockSize = 64, maxRequestBodySize = 200))
        val client = fixture.client(CoapClientConfig { preferredBlockSize = 64 })

        val answer = client.send(post(fixture.uri(server, "/r"), "x".repeat(300)))
        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, answer?.code)
        assertEquals(emptyList(), taken)
    }

    @Test
    fun rfc7967Section2_1OnAConnectionItIsDoneWhenItWasWritten() = runTest {
        for (scheme in listOf(CoapScheme.COAP_TCP, CoapScheme.COAP_WS)) {
            val fixture = ReliableFixture(this)
            val received = mutableListOf<String>()
            fixture.server(scheme = scheme) {
                resource("r") {
                    post {
                        received += payload.decodeToString()
                        CoapResponse.changed()
                    }
                }
            }
            val client = fixture.client()
            val start = fixture.now

            assertNull(client.send(post(fixture.uri("/r", scheme = scheme), "21.5")))

            assertTrue(fixture.now - start < 1.seconds, "$scheme: ${fixture.now - start}")
            assertEquals(0, client.endpoint.exchangeCount())
            delay(100.milliseconds)
            assertEquals(listOf("21.5"), received)
            assertEquals(emptyList(), fixture.sent(CoapCode.CHANGED))
        }
    }

    @Test
    fun aProtectedRequestIsDoneWhenItIsAcknowledged() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.sensor(CoapServerConfig(security = ServerSide()))
        val client = fixture.client(CoapClientConfig { security = ClientSide() })

        assertNull(client.send(post(fixture.uri(server, "/r"), "21.5")))

        assertEquals(listOf("21.5"), taken)
        assertEquals(0, client.endpoint.exchangeCount())
    }

    @Test
    fun rfc8613Section8_4AnAckWhoseResponseFailedVerificationStillSaysThatItArrived() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        fixture.scripted(transport) { request -> CoapMessage.response(request, CoapCode.CHANGED) }
        val client = fixture.client(CoapClientConfig { security = ClientSide() })
        val start = fixture.now

        assertNull(client.send(post(transport.uri(), "21.5")))
        assertTrue(fixture.now - start < 1.seconds)
    }

    @Test
    fun rfc9175Section2_3AnEchoChallengeInTheAckIsStillMet() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        val client = fixture.client()
        val sending = async { client.send(post(transport.uri(), "21.5")) }
        val first = transport.receive() as DatagramEvent.Received
        val request = UdpMessageCodec.decode(first.datagram)
        val refused = CoapMessage.response(request, CoapCode.UNAUTHORIZED) {
            type = CoapMessageType.ACK
            messageId = request.messageId
            options { echo("fresh".encodeToByteArray()) }
        }
        transport.send(first.from, UdpMessageCodec.encode(refused))

        val second = UdpMessageCodec.decode((transport.receive() as DatagramEvent.Received).datagram)
        transport.send(first.from, UdpMessageCodec.encode(CoapMessage.empty(CoapMessageType.ACK, second.messageId)))

        assertNull(sending.await())
        assertEquals("fresh" to 26, second.options.echo?.decodeToString() to second.options.noResponse)
    }

    @Test
    fun rfc7252Section5_6_1ASilentWriteInvalidatesTheCache() = runTest {
        val fixture = StackFixture(this)
        var value = "1"
        var reads = 0
        val server = fixture.server {
            resource("r") {
                get {
                    reads++
                    CoapResponse.content(value).withOptions { maxAge(60) }
                }
                put {
                    value = payload.decodeToString()
                    CoapResponse.changed()
                }
            }
        }
        val client = fixture.client(CoapClientConfig { responseCache = ResponseCacheConfig() })
        val uri = fixture.uri(server, "/r")
        assertEquals("1", client.get(uri).payloadAsText())
        assertEquals("1", client.get(uri).payloadAsText())
        assertEquals(1, reads)

        client.send(CoapRequest.Builder(CoapCode.PUT, CoapUri.parse(uri)).payload("2").build())

        assertEquals("2", client.get(uri).payloadAsText())
    }

    @Test
    fun requestAndObserveNeedAResponseAndSendNeedsNone() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.sensor()
        val client = fixture.client()
        val uri = fixture.uri(server, "/r")

        for (value in listOf(26, 27, 31, 255)) {
            assertFailsWith<IllegalArgumentException>("$value") { client.request(post(uri, "x") { noResponse(value) }) }
            val observation = client.observe(uri) { options { noResponse(value) } }
            assertFailsWith<IllegalArgumentException>("$value") { observation.first() }
        }
        for (value in listOf(0, 2, 8, 16, 24)) {
            assertFailsWith<IllegalArgumentException>("$value") { client.send(post(uri, "x") { noResponse(value) }) }
        }
        assertEquals(emptyList(), fixture.traffic.filter { it.fate == DatagramFate.DELIVERED })
        assertNull(client.send(post(uri, "x") { noResponse(26) }))
    }

    @Test
    fun rfc7967Section2_1ARequestThatLeavesAClassOpenStillWaits() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.sensor()
        val client = fixture.client(CoapClientConfig { requestTimeout = 5.seconds })

        val request = post(fixture.uri(server, "/r"), "x") { noResponse(2) }
        val error = assertFailsWith<CoapException> { client.request(request) }

        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, error.reason)
        assertContentEquals(listOf("x"), taken)
    }
}
