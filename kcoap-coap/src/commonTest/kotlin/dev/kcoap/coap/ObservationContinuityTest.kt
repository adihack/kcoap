package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.ObserveCancellation
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.DatagramEvent
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeoutOrNull

/**
 * What an observation outlives, a body that could not be downloaded, and what it never leaves behind on the server: an
 * observer whose collector is gone (RFC 7641 §3.6, RFC 8323 §7.4).
 */
class ObservationContinuityTest {
    /** An observable resource of [size] letters, whose handler takes [work]. */
    private class Letters(var size: Int, var work: Duration = Duration.ZERO) : ObservableResource("letters") {
        var letter = 'a'

        override suspend fun handleGet(context: RequestContext): CoapResponse {
            val current = letter
            delay(work)
            return CoapResponse.content(ByteArray(size) { current.code.toByte() })
        }

        fun change(next: Char) {
            letter = next
            notifyObservers()
        }
    }

    private companion object {
        /** A datagram size that takes blocks of 64 bytes, so the representations need several. */
        const val SMALL = 128
    }

    private fun List<CoapResponse>.letters(): String = map { response ->
        response.payload.map { it.toInt().toChar() }.toSet().singleOrNull() ?: '!'
    }.joinToString("")

    private fun StackFixture.dropped(): List<EndpointEvent.PartialBodyDropped> = events.filterIsInstance<EndpointEvent.PartialBodyDropped>()

    private fun isFollowUp(bytes: ByteArray): Boolean {
        val message = UdpMessageCodec.decode(bytes)
        return message.isRequest && (message.options.block2?.number ?: 0) > 0
    }

    // ---------------------------------------------------------------- a body that could not be downloaded

    @Test
    fun rfc7641Section1_3AResourceThatChangesDuringEveryDownloadStillReachesItsFinalState() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        var followUps = 0
        // Each block 1 of the first eight shows another representation; no further notification comes.
        fixture.scripted(transport) { request ->
            val number = request.options.block2?.number ?: 0
            if (number > 0) followUps++
            val etag = if (number == 0L) followUps else followUps + 1
            val settled = etag > 8
            CoapMessage.build {
                code = CoapCode.CONTENT
                options {
                    if (request.options.observe == 0L) observe(1)
                    etag(byteArrayOf(minOf(etag, 9).toByte()))
                    block2(BlockOption(number, number == 0L, 2))
                }
                payload = ByteArray(64) { if (settled) 'z'.code.toByte() else 'x'.code.toByte() }
            }
        }
        val received = mutableListOf<CoapResponse>()
        val job = launch { fixture.client().observe(transport.uri()).collect { received += it } }
        delay(1.minutes)

        assertEquals("z", received.letters(), "the state the resource settled on")
        assertTrue(fixture.dropped().isNotEmpty(), "every body given up is reported")
        assertTrue(job.isActive)
        job.cancel()
    }

    @Test
    fun rfc7959Section2_6ALostFollowUpIsAskedForAgainWhenNoNewerNotificationComes() = runTest {
        val fixture = StackFixture(this)
        val resource = Letters(200)
        val server = fixture.server(maxDatagramSize = SMALL) { add(resource) }
        val client = fixture.client()
        val received = mutableListOf<CoapResponse>()
        val job = launch { client.observe(fixture.uri(server, "/letters")).collect { received += it } }
        delay(1.seconds)

        fixture.network.filter = { !isFollowUp(it.bytes) }
        resource.change('b')
        delay(60.seconds)
        assertEquals("a", received.letters())
        fixture.network.filter = { true }
        delay(10.minutes)

        assertEquals("ab", received.letters())
        assertEquals(1, resource.observerCount)
        assertTrue(fixture.dropped().all { it.detail.startsWith("No ") }, "${fixture.dropped()}")
        resource.change('c')
        delay(1.seconds)
        assertEquals("abc", received.letters(), "and the observation goes on")
        job.cancel()
    }

    @Test
    fun rfc7641Section3_4ANewerNotificationTakesOverFromABodyThatFailed() = runTest {
        val fixture = StackFixture(this)
        val resource = Letters(200)
        val server = fixture.server(maxDatagramSize = SMALL) { add(resource) }
        val received = mutableListOf<CoapResponse>()
        val client = fixture.client(CoapClientConfig { requestTimeout = 5.seconds })
        val job = launch { client.observe(fixture.uri(server, "/letters")).collect { received += it } }
        delay(1.seconds)

        fixture.network.filter = { !isFollowUp(it.bytes) }
        resource.change('b')
        delay(3.seconds)
        resource.change('c')
        delay(1.seconds)
        fixture.network.filter = { true }
        delay(1.minutes)

        assertEquals("ac", received.letters())
        assertEquals(1, fixture.dropped().size)
        job.cancel()
    }

    @Test
    fun rfc7959Section2_6ARepresentationThatShrinksDuringItsDownloadDoesNotEndTheObservation() = runTest {
        val fixture = StackFixture(this)
        val resource = Letters(1000)
        val server = fixture.server(maxDatagramSize = SMALL) { add(resource) }
        fixture.network.conditions = LinkConditions(latency = 50.milliseconds)
        val received = mutableListOf<CoapResponse>()
        val job = launch { fixture.client().observe(fixture.uri(server, "/letters")).collect { received += it } }
        // Block 10 or so of 16 is under way, and the new representation ends long before it.
        delay(1.seconds)
        resource.size = 200
        resource.change('b')
        delay(1.minutes)

        assertTrue(fixture.traffic.any { it.message?.code == CoapCode.BAD_OPTION }, "the server had to refuse a block")
        assertTrue(job.isActive, "the registration is as good as before")
        assertEquals('b' to 200, received.last().payload.first().toInt().toChar() to received.last().payloadSize)
        resource.change('c')
        delay(1.seconds)
        assertEquals("c", received.takeLast(1).letters())
        job.cancel()
    }

    @Test
    fun rfc7641Section3_2AnErrorToARequestForABlockIsNoNotification() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        var refusals = 3
        fixture.scripted(transport) { request ->
            val number = request.options.block2?.number ?: 0
            if (request.options.observe == null && refusals-- > 0) return@scripted CoapMessage.build { code = CoapCode.SERVICE_UNAVAILABLE }
            CoapMessage.build {
                code = CoapCode.CONTENT
                options {
                    if (request.options.observe == 0L) observe(1)
                    etag(byteArrayOf(1))
                    block2(BlockOption(number, number == 0L, 2))
                }
                payload = ByteArray(64) { 'z'.code.toByte() }
            }
        }
        val received = mutableListOf<CoapResponse>()
        val job = launch { fixture.client().observe(transport.uri()).collect { received += it } }
        delay(1.minutes)

        assertEquals(listOf(CoapCode.CONTENT to 128), received.map { it.code to it.payloadSize }, "only what the server notified of")
        assertEquals(3, fixture.dropped().size, "and each attempt asks once, not at once again")
        assertTrue(job.isActive)
        job.cancel()
    }

    @Test
    fun anObservationWhoseBodiesNeverArriveEndsAfterABound() = runTest {
        val fixture = StackFixture(this)
        val resource = Letters(200)
        val server = fixture.server(maxDatagramSize = SMALL) { add(resource) }
        val received = mutableListOf<CoapResponse>()
        val client = fixture.client(CoapClientConfig { requestTimeout = 5.seconds })
        var failure: Throwable? = null
        val job = launch { failure = runCatching { client.observe(fixture.uri(server, "/letters")).collect { received += it } }.exceptionOrNull() }
        delay(1.seconds)

        fixture.network.filter = { !isFollowUp(it.bytes) }
        resource.change('b')
        delay(10.minutes)

        assertTrue(job.isCompleted, "a server that never completes a body is noticed")
        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, assertIs<CoapException>(failure).reason)
        assertEquals("a", received.letters())
        assertEquals(0, resource.observerCount, "the client deregistered")
        assertEquals(0, client.observationCount())
    }

    @Test
    fun aRegistrationWhoseBodyNeverArrivesFailsToo() = runTest {
        val fixture = StackFixture(this)
        val resource = Letters(200)
        val server = fixture.server(maxDatagramSize = SMALL) { add(resource) }
        fixture.network.filter = { !isFollowUp(it.bytes) }
        val client = fixture.client(CoapClientConfig { requestTimeout = 5.seconds })

        val failure = runCatching { client.observe(fixture.uri(server, "/letters")).first() }.exceptionOrNull()
        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, assertIs<CoapException>(failure).reason)
        delay(1.seconds)
        assertEquals(0, resource.observerCount)
    }

    // ---------------------------------------------------------------- the block size of notifications

    @Test
    fun rfc7959Section2_6TheRegistrationProposesTheBlockSizeOfTheNotifications() = runTest {
        val fixture = StackFixture(this)
        val resource = Letters(200)
        val server = fixture.server { add(resource) }
        val client = fixture.client(CoapClientConfig { preferredBlockSize = 64 })
        val received = mutableListOf<CoapResponse>()
        val job = launch { client.observe(fixture.uri(server, "/letters")).collect { received += it } }
        delay(1.seconds)
        resource.change('b')
        delay(1.seconds)

        val registration = fixture.sentBy(client.endpoint).first()
        assertEquals(BlockOption(0, false, 2), registration.options.block2)
        val notifications = fixture.sentBy(server.endpoint).filter { it.options.observe != null }
        assertEquals(listOf(64, 64), notifications.map { it.options.block2?.size })
        assertEquals("ab", received.letters())
        job.cancel()
        delay(1.seconds)
        assertEquals(0, resource.observerCount)
    }

    // ---------------------------------------------------------------- a collector that leaves early

    /** A collector on a connection that leaves after [patience], before the handler answered, then what is left. */
    private suspend fun TestScope.leavesEarly(scheme: CoapScheme, patience: Duration) {
        val fixture = ReliableFixture(this)
        val resource = Letters(10, work = 700.milliseconds)
        val server = fixture.server(scheme = scheme) { add(resource) }
        val client = fixture.client(
            CoapClientConfig { observeCancellation = ObserveCancellation.FORGET },
            fixture.endpointConfig(ReliableTransportConfig(idleTimeout = 20.seconds)),
        )

        assertNull(withTimeoutOrNull(patience) { client.observe(fixture.uri("/letters", scheme = scheme)).first() })
        delay(5.seconds)

        assertEquals(0, resource.observerCount, "RFC 8323 §7.4: the client MUST deregister")
        assertEquals(0, client.observationCount())
        assertEquals(0, client.endpoint.exchangeCount())
        repeat(3) {
            resource.change('b')
            delay(10.seconds)
        }
        delay(10.seconds)
        assertTrue(fixture.events.any { it is EndpointEvent.ConnectionClosed }, "nothing keeps the idle connection open")
        server.close()
    }

    @Test
    fun rfc8323Section7_4ACollectorThatLeavesBeforeTheFirstResponseDeregistersOverTcp() = runTest {
        leavesEarly(CoapScheme.COAP_TCP, 500.milliseconds)
    }

    @Test
    fun rfc8323Section7_4ACollectorThatLeavesBeforeTheFirstResponseDeregistersOverWebSockets() = runTest {
        leavesEarly(CoapScheme.COAP_WS, 500.milliseconds)
    }

    @Test
    fun rfc8323Section7_4ARegistrationThatTimesOutDeregisters() = runTest {
        for (isQBlock in listOf(false, true)) {
            val fixture = ReliableFixture(this)
            val resource = Letters(10, work = 3.seconds)
            val serverConfig = CoapServerConfig(qBlock = QBlockServerConfig(isEnabled = isQBlock))
            val server = fixture.server(config = serverConfig) { add(resource) }
            val mode = if (isQBlock) QBlockMode.ASSUME_SUPPORTED else QBlockMode.OFF
            val client = fixture.client(
                CoapClientConfig {
                    requestTimeout = 2.seconds
                    qBlock = QBlockClientConfig(mode, onReliableTransports = true)
                },
            )

            val failure = runCatching { client.observe(fixture.uri("/letters")).first() }.exceptionOrNull()
            assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, assertIs<CoapException>(failure).reason)
            delay(20.seconds)

            assertEquals(0, resource.observerCount, "its deregistration overtook it on the server, and still counts")
            val requests = fixture.sent(byServer = false).filter { it.isRequest }
            assertEquals(listOf(0L, 1L), requests.map { it.options.observe }, "Q-Block $isQBlock")
            assertEquals(isQBlock, requests.first().options.qBlock2List.isNotEmpty())
            assertEquals(0, client.endpoint.exchangeCount())
            server.close()
        }
    }

    @Test
    fun aCollectorThatLeavesBeforeAnAnswerWithoutObserveSendsNothingMore() = runTest {
        val fixture = ReliableFixture(this)
        val server = fixture.server {
            resource("plain") {
                get {
                    delay(700.milliseconds)
                    CoapResponse.content("x")
                }
            }
        }
        val client = fixture.client()
        assertNull(withTimeoutOrNull(500.milliseconds) { client.observe(fixture.uri("/plain")).first() })
        delay(5.seconds)
        assertEquals(1, fixture.sent(byServer = false).count { it.isRequest }, "nothing was registered")
        assertEquals(0, client.endpoint.exchangeCount())
        server.close()
    }

    @Test
    fun aCollectorThatLeavesDuringTheDownloadOfAnAnswerWithoutObserveStopsIt() = runTest {
        val fixture = ReliableFixture(this)
        val server = fixture.server {
            resource("plain") {
                get {
                    delay(500.milliseconds)
                    CoapResponse.content(ByteArray(300))
                }
            }
        }
        val connector = StallingConnector(fixture.connections.connector)
        val client = CoapClient(
            CoapEndpoint(backgroundScope, fixture.endpointConfig(), connectors = listOf(connector)),
            CoapClientConfig { preferredBlockSize = 64 },
        )
        val job = launch { client.observe(fixture.uri("/plain")).collect {} }
        delay(200.milliseconds)
        connector.isStalled = true
        delay(800.milliseconds)
        assertEquals(1, client.endpoint.exchangeCount(), "the request for the second block")

        job.cancel()
        delay(1.milliseconds)
        assertEquals(0, client.endpoint.exchangeCount(), "nobody is left to download the rest for")
        server.close()
    }

    @Test
    fun rfc7641Section3_6OverUdpACollectorThatLeavesEarlyIsResetByItsNextNotification() = runTest {
        val fixture = StackFixture(this)
        val resource = Letters(10, work = 700.milliseconds)
        val server = fixture.server { add(resource) }
        val client = fixture.client()
        assertNull(withTimeoutOrNull(500.milliseconds) { client.observe(fixture.uri(server, "/letters")).first() })
        delay(5.seconds)
        resource.change('b')
        delay(5.seconds)
        assertEquals(0, resource.observerCount)
        assertEquals(0, client.endpoint.exchangeCount())
    }

    // ---------------------------------------------------------------- a deregistration that overtakes its registration

    @Test
    fun rfc7641Section3_6ADeregistrationDuringItsRegistrationIsNotLost() = runTest {
        for (isQBlock in listOf(false, true)) {
            val fixture = StackFixture(this)
            val resource = Letters(10, work = 1.seconds)
            val config = CoapServerConfig(amplification = AmplificationPolicy.OFF, qBlock = QBlockServerConfig(isEnabled = true))
            val server = fixture.server(config) { add(resource) }
            val transport = fixture.transport()
            suspend fun observe(value: Long, id: Int, tokenByte: Byte) = transport.send(
                fixture.address(server.endpoint),
                UdpMessageCodec.encode(
                    CoapMessage.request(CoapCode.GET) {
                        type = CoapMessageType.NON
                        messageId = id
                        token = byteArrayOf(tokenByte)
                        options {
                            uriPath("letters")
                            observe(value)
                            if (isQBlock) qBlock2(BlockOption(0, true, 2))
                        }
                    },
                ),
            )
            observe(0, id = 1, tokenByte = 7)
            observe(0, id = 2, tokenByte = 8)
            delay(500.milliseconds)
            observe(1, id = 3, tokenByte = 7)
            delay(5.seconds)

            assertEquals(1, resource.observerCount, "only the token that was not deregistered; Q-Block $isQBlock")
            val answers = List(3) { UdpMessageCodec.decode((transport.receive() as DatagramEvent.Received).datagram) }
            assertTrue(answers.filter { it.token.single() == 7.toByte() }.all { it.options.observe == null }, "§4.1: answered as a plain GET")
            assertEquals(1, answers.count { it.options.observe != null })

            observe(0, id = 4, tokenByte = 7)
            delay(5.seconds)
            assertEquals(2, resource.observerCount, "the token may register again afterwards")
            server.close()
        }
    }
}
