package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.QBlockCapabilities.Capability
import dev.kcoap.coap.stack.TransmissionParameters
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import dev.kcoap.transport.SessionEndReason
import dev.kcoap.transport.SessionId
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * How the client chooses between Q-Block (RFC 9177) and RFC 7959 (§4.1): the probe, what it caches and
 * when it forgets it, the requests that always use RFC 7959, and the fallback when a server rejects Q-Block.
 */
class QBlockSupportTest {
    private fun body(size: Int): ByteArray = ByteArray(size) { (it % 251).toByte() }

    private val qBlockOptions = setOf(CoapOptions.Q_BLOCK1.number, CoapOptions.Q_BLOCK2.number)

    private fun CoapMessage.hasQBlock(): Boolean = options.any { it.number in qBlockOptions }

    private suspend fun TestScope.scripted(
        qBlock: QBlockClientConfig = QBlockClientConfig(QBlockMode.PROBE),
        security: ClientMessageSecurity? = null,
    ): QBlockClientTest.Setup {
        val fixture = StackFixture(this)
        val server = QBlockTestServer(fixture.transport(), backgroundScope, { fixture.now })
        val client = fixture.client(CoapClientConfig {
            this.security = security
            preferredBlockSize = 64
            this.qBlock = qBlock
        })
        return QBlockClientTest.Setup(fixture, server, client)
    }

    private fun probes(setup: QBlockClientTest.Setup): List<CoapMessage> =
        setup.requests().filter { it.options.path == "/.well-known/core" }

    private suspend fun CoapClient.known(peer: Endpoint, isProtected: Boolean = false): Capability? =
        qBlock!!.support.known(peer, isProtected)

    // ---------------------------------------------------------------- a server without Q-Block

    @Test
    fun rfc9177Section4_1AServerWithoutQBlockAnswersTheProbe402AndRequestsUseRfc7959() = runTest {
        val fixture = StackFixture(this)
        var stored = ByteArray(0)
        val server = fixture.server {
            resource("big") {
                get { CoapResponse.content(body(3000)) }
                put {
                    stored = payload
                    CoapResponse.changed()
                }
            }
        }
        val client = fixture.client(CoapClientConfig { qBlock = QBlockClientConfig(QBlockMode.PROBE) })

        val got = client.get(fixture.uri(server, "/big"))
        val put = client.put(fixture.uri(server, "/big"), body(2000))

        assertContentEquals(body(3000), got.payload)
        assertEquals(CoapCode.CHANGED, put.code)
        assertContentEquals(body(2000), stored)
        val sent = fixture.sentBy(client.endpoint).filter { it.isRequest }
        assertEquals(1, sent.count { it.hasQBlock() }, "only the probe carries Q-Block")
        assertEquals("/.well-known/core", sent.first().options.path)
        assertTrue(sent.drop(1).any { it.options.block1 != null } && sent.drop(1).any { it.options.block2 != null })
        val probeAnswer = fixture.traffic.mapNotNull { it.message }.first { it.isResponse }
        assertEquals(CoapCode.BAD_OPTION, probeAnswer.code)
        assertEquals(Capability.UNSUPPORTED, client.known(fixture.address(server.endpoint)))
        val fallback = fixture.events.filterIsInstance<EndpointEvent.QBlockFallback>().single()
        assertTrue(fallback.detail.contains("4.02"), fallback.detail)
        assertTrue(fallback.toString().startsWith("QBlockFallback("))
    }

    @Test
    fun rfc9177Section4_1InAssumeSupportedModeA402IsAnsweredWithRfc7959AndRemembered() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server { resource("big") { get { CoapResponse.content(body(3000)) } } }
        val client = fixture.client(CoapClientConfig { qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED) })

        val first = client.get(fixture.uri(server, "/big"))
        val second = client.get(fixture.uri(server, "/big"))

        assertContentEquals(body(3000), first.payload)
        assertContentEquals(body(3000), second.payload)
        val sent = fixture.sentBy(client.endpoint).filter { it.isRequest }
        assertEquals(1, sent.count { it.hasQBlock() }, "rejected once, then RFC 7959 only")
        assertTrue(sent.none { it.options.path == "/.well-known/core" }, "no probe in this mode")
        assertEquals(Capability.UNSUPPORTED, client.known(fixture.address(server.endpoint)))
        assertEquals(1, fixture.events.filterIsInstance<EndpointEvent.QBlockFallback>().size)
    }

    /** With a cache and without one, in both modes, and for an observation too; the next request uses Q-Block again. */
    @Test
    fun aRequestThatAvoidsQBlockGoesWithoutItAndWithoutAProbe() = runTest {
        for (mode in listOf(QBlockMode.ASSUME_SUPPORTED, QBlockMode.PROBE)) {
            for (cache in listOf(null, ResponseCacheConfig())) {
                val fixture = StackFixture(this)
                val server = fixture.server(CoapServerConfig(qBlock = QBlockServerConfig(isEnabled = true))) {
                    add(object : ObservableResource("big") {
                        override suspend fun handleGet(context: RequestContext) = CoapResponse.content(body(3000))
                        override suspend fun handlePut(context: RequestContext) = CoapResponse.changed()
                    })
                }
                val config = CoapClientConfig {
                    qBlock = QBlockClientConfig(mode)
                    responseCache = cache
                }
                val client = fixture.client(config)
                val uri = CoapUri.parse(fixture.uri(server, "/big"))

                client.put(uri, body(3000)) { avoidsQBlock = true }
                assertContentEquals(body(3000), client.get(uri) { avoidsQBlock = true }.payload)
                val observed = CoapRequest.Builder(CoapCode.GET, uri).apply { avoidsQBlock = true }.build()
                assertContentEquals(body(3000), client.observe(observed).first().payload)

                val sent = fixture.sentBy(client.endpoint).filter { it.isRequest }
                assertTrue(sent.none { it.hasQBlock() || it.options.path == "/.well-known/core" }, "$mode: $sent")
                client.get(uri) { bypassesCache = true }
                assertTrue(fixture.sentBy(client.endpoint).any { it.hasQBlock() }, "$mode")
            }
        }
    }

    @Test
    fun rfc7252Section5_4_1AResetToANonConfirmableQBlockRequestFallsBackToRfc7959() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server { resource("big") { get { CoapResponse.content(body(3000)) } } }
        val client = fixture.client(CoapClientConfig { qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED) })

        val response = client.get(fixture.uri(server, "/big")) { nonConfirmable() }

        assertContentEquals(body(3000), response.payload)
        val wire = fixture.traffic.mapNotNull { it.message }
        assertEquals(CoapMessageType.RST, wire[1].type, "the server rejects the Q-Block2 request")
        assertTrue(wire.drop(2).filter { it.isRequest }.none { it.hasQBlock() })
        assertEquals(0, client.endpoint.exchangeCount())
        assertEquals(0, client.endpoint.leaseCount())
    }

    @Test
    fun rfc9177Section4_1AResetToAQBlockMessageInProbeModeForgetsTheProbe() = runTest {
        val setup = scripted()
        setup.server.resources["/big"] = body(300)
        setup.client.get(setup.server.uri("/big"))
        setup.server.script = { from, request ->
            val reject = request.options.qBlock2 != null && request.options.path == "/big"
            if (reject) send(from, CoapMessage.empty(CoapMessageType.RST, request.messageId))
            reject
        }

        val failure = runCatching { setup.client.get(setup.server.uri("/big")) { nonConfirmable() } }

        assertTrue(failure.isSuccess, "RFC 7959 answered: ${failure.exceptionOrNull()}")
        assertNull(setup.client.known(setup.server.address), "the next request probes again")
    }

    @Test
    fun rfc7252Section5_4_1A402AfterEmptyAcksIsTheAnswerAndTheCapabilityStays() = runTest {
        val setup = scripted()
        setup.server.script = { from, request ->
            // Every block before the last was acknowledged; the handler rejects an option of the request.
            val last = request.options.qBlock1?.more == false
            if (last) {
                send(from, CoapMessage.response(request, CoapCode.BAD_OPTION) {
                    type = CoapMessageType.ACK
                    messageId = request.messageId
                })
            }
            last
        }

        val response = setup.client.put(setup.server.uri("/store"), body(200))

        assertEquals(CoapCode.BAD_OPTION, response.code)
        val blocks = setup.requests().filter { it.options.qBlock1 != null }
        assertEquals(4, blocks.size)
        assertTrue(setup.requests().none { it.options.block1 != null }, "nothing sent again with RFC 7959")
        assertEquals(Capability.SUPPORTED, setup.client.known(setup.server.address))
        assertTrue(setup.fixture.events.none { it is EndpointEvent.QBlockFallback })
        setup.assertNothingLeft()
    }

    /** RFC 7252 §5.2.2: an Empty ACK says that the request arrived, not that the server knows its options. */
    @Test
    fun rfc9177Section4_1ASeparate402RejectsQBlockLikeAPiggybackedOne() = runTest {
        val setup = scripted(QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED))
        setup.server.resources["/big"] = body(600)
        setup.server.script = { from, request ->
            if (request.hasQBlock()) {
                send(from, CoapMessage.empty(CoapMessageType.ACK, request.messageId))
                delay(200.milliseconds)
                send(from, CoapMessage.response(request, CoapCode.BAD_OPTION) {
                    type = CoapMessageType.CON
                    messageId = request.messageId xor 0x8000
                })
            }
            request.hasQBlock()
        }

        assertContentEquals(body(600), setup.client.get(setup.server.uri("/big")).payload)

        assertEquals(1, setup.requests().count { it.hasQBlock() })
        assertEquals(1, setup.fixture.events.count { it is EndpointEvent.QBlockFallback })
        setup.assertNothingLeft()
    }

    /** An upload goes on with each Empty ACK: here the 4.02s come once every block was acknowledged. */
    @Test
    fun rfc9177Section4_1ASeparate402RejectsAnUploadOfWhichEveryBlockWasAcknowledged() = runTest {
        val upload = refusedUpload(refusal = 200.milliseconds)

        assertEquals(CoapCode.CHANGED, upload.response.code)
        assertContentEquals(body(600), upload.received)
        assertEquals(10, upload.setup.requests().count { it.options.qBlock1 != null }, "every block went out before the first 4.02")
        assertEquals(1, upload.setup.fixture.events.count { it is EndpointEvent.QBlockFallback })
        upload.setup.assertNothingLeft()
    }

    /** No handler sees part of a body, so a 4.02 that comes while blocks are unsent answers no request, whichever block it is to. */
    @Test
    fun rfc9177Section4_1A402BeforeTheWholeBodyWentOutRejectsQBlockThoughTheFirstOneWasLost() = runTest {
        val upload = refusedUpload(refusal = 5.milliseconds, losesTheFirst = true)

        assertEquals(CoapCode.CHANGED, upload.response.code)
        assertContentEquals(body(600), upload.received)
        assertTrue(upload.setup.requests().none { it.options.qBlock1?.more == false }, "the last block never went out")
        assertEquals(1, upload.setup.fixture.events.count { it is EndpointEvent.QBlockFallback })
        upload.setup.assertNothingLeft()
    }

    private class Upload(val setup: QBlockClientTest.Setup, val response: CoapResponse, val received: ByteArray)

    /**
     * PUTs 600 bytes to a server without Q-Block that acknowledges each block after 10 ms and sends a separate 4.02 to it
     * [refusal] after it came (RFC 7252 §5.2.2), of which the first is lost if [losesTheFirst].
     */
    private suspend fun TestScope.refusedUpload(refusal: Duration, losesTheFirst: Boolean = false): Upload {
        val setup = scripted(QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED))
        var received = ByteArray(0)
        setup.server.script = { from, request ->
            val qBlock = request.options.qBlock1
            val block = request.options.block1
            if (qBlock != null) {
                backgroundScope.launch {
                    delay(10.milliseconds)
                    send(from, CoapMessage.empty(CoapMessageType.ACK, request.messageId))
                }
                backgroundScope.launch {
                    delay(refusal)
                    if (losesTheFirst && qBlock.number == 0L) return@launch
                    send(from, CoapMessage.response(request, CoapCode.BAD_OPTION) {
                        type = CoapMessageType.CON
                        messageId = request.messageId xor 0x8000
                    })
                }
            } else if (block != null) {
                received += request.payload
                send(from, CoapMessage.response(request, if (block.more) CoapCode.CONTINUE else CoapCode.CHANGED) {
                    type = CoapMessageType.ACK
                    messageId = request.messageId
                    options { block1(block) }
                })
            }
            qBlock != null || block != null
        }
        return Upload(setup, setup.client.put(setup.server.uri("/store"), body(600)), received)
    }

    // ---------------------------------------------------------------- the probe

    @Test
    fun rfc9177Section4_1ConcurrentRequestsShareOneProbe() = runTest {
        val setup = scripted()
        setup.server.resources["/big"] = body(300)

        val responses = List(3) { async { setup.client.get(setup.server.uri("/big")) { nonConfirmable() } } }.awaitAll()

        assertTrue(responses.all { it.payload.contentEquals(body(300)) })
        assertEquals(1, probes(setup).size)
        assertEquals(1, setup.client.qBlock!!.support.size())
    }

    @Test
    fun rfc9177Section4_1AProbeWithoutAnswerFallsBackAndIsRepeatedAfterAMinute() = runTest {
        val setup = scripted()
        setup.server.resources["/small"] = body(40)
        var silent = true
        setup.fixture.network.filter = { datagram ->
            val isProbe = runCatching { UdpMessageCodec.decode(datagram.bytes) }.getOrNull()?.options?.path == "/.well-known/core"
            !silent || !isProbe
        }

        val first = setup.client.get(setup.server.uri("/small"))
        silent = false
        val second = setup.client.get(setup.server.uri("/small"))
        delay(1.minutes)
        val third = setup.client.get(setup.server.uri("/small"))

        assertTrue(listOf(first, second, third).all { it.payload.contentEquals(body(40)) })
        assertEquals(2, probes(setup).map { it.messageId }.toSet().size, "one probe, then another after a minute")
        assertEquals(Capability.SUPPORTED, setup.client.known(setup.server.address))
        val gets = setup.requests().filter { it.options.path == "/small" }
        assertEquals(listOf(false, false, true), gets.map { it.hasQBlock() }, "RFC 7959 until the probe succeeds")
        val fallback = setup.fixture.events.filterIsInstance<EndpointEvent.QBlockFallback>().single()
        assertTrue(fallback.detail.contains("no answer"), fallback.detail)
    }

    @Test
    fun aProbeAnsweredWithAResetOrWithoutQBlockMeansNoSupport() = runTest {
        val reset = scripted()
        reset.server.script = { from, request ->
            send(from, CoapMessage.empty(CoapMessageType.RST, request.messageId))
            true
        }
        assertFailsWith<CoapException> { reset.client.get(reset.server.uri("/x")) }
        assertEquals(Capability.UNSUPPORTED, reset.client.known(reset.server.address))

        val plain = scripted()
        plain.server.script = { from, request ->
            val probe = request.options.path == "/.well-known/core"
            if (probe) {
                send(from, CoapMessage.response(request, CoapCode.CONTENT) {
                    type = CoapMessageType.ACK
                    messageId = request.messageId
                    options { block2(BlockOption(0, true, 0)) }
                    payload = ByteArray(16)
                })
            }
            probe
        }
        plain.server.resources["/small"] = body(40)
        assertContentEquals(body(40), plain.client.get(plain.server.uri("/small")).payload)
        assertEquals(Capability.UNSUPPORTED, plain.client.known(plain.server.address))
    }

    @Test
    fun rfc9177Section4_1AProbeAnswered402WithTheRejectedOptionMeansNoSupport() = runTest {
        // libcoap 4.3.5 without -L repeats the Q-Block2 option it rejects in its 4.02.
        val setup = scripted()
        setup.server.script = { from, request ->
            val probe = request.options.path == "/.well-known/core"
            if (probe) {
                send(from, CoapMessage.response(request, CoapCode.BAD_OPTION) {
                    type = CoapMessageType.ACK
                    messageId = request.messageId
                    options { qBlock2(BlockOption(0, false, 0)) }
                    payload("Bad Option")
                })
            }
            probe
        }
        setup.server.resources["/small"] = body(40)

        assertContentEquals(body(40), setup.client.get(setup.server.uri("/small")).payload)

        assertEquals(Capability.UNSUPPORTED, setup.client.known(setup.server.address))
        assertTrue(setup.requests().filter { it.options.path == "/small" }.none { it.hasQBlock() })
    }

    @Test
    fun rfc9177Section4_1AProbeAnswerMixingBlockAndQBlockMeansNoSupport() = runTest {
        val setup = scripted()
        setup.server.script = { from, request ->
            val probe = request.options.path == "/.well-known/core"
            if (probe) {
                send(from, CoapMessage.response(request, CoapCode.CONTENT) {
                    type = CoapMessageType.ACK
                    messageId = request.messageId
                    options {
                        block2(BlockOption(0, true, 0))
                        qBlock2(BlockOption(0, true, 0))
                    }
                    payload = ByteArray(16)
                })
            }
            probe
        }
        setup.server.resources["/small"] = body(40)

        assertContentEquals(body(40), setup.client.get(setup.server.uri("/small")).payload)

        assertEquals(Capability.UNSUPPORTED, setup.client.known(setup.server.address))
        assertTrue(setup.requests().filter { it.options.path == "/small" }.none { it.hasQBlock() })
    }

    @Test
    fun rfc9175Section2_3AProbeChallengedWithEchoIsRepeatedWithIt() = runTest {
        val setup = scripted()
        val echo = byteArrayOf(9, 8, 7)
        setup.server.script = { from, request ->
            val challenge = request.options.path == "/.well-known/core" && request.options.echo == null
            if (challenge) {
                send(from, CoapMessage.response(request, CoapCode.UNAUTHORIZED) {
                    type = CoapMessageType.ACK
                    messageId = request.messageId
                    options { echo(echo) }
                })
            }
            challenge
        }

        setup.client.get(setup.server.uri("/x"))

        assertEquals(2, probes(setup).size)
        assertContentEquals(echo, probes(setup).last().options.echo)
        assertEquals(Capability.SUPPORTED, setup.client.known(setup.server.address))
    }

    @Test
    fun rfc7252Section5_4_1AProbeAnswerWithAnUnknownCriticalOptionMeansNoSupport() = runTest {
        val setup = scripted()
        setup.server.script = { from, request ->
            val probe = request.options.path == "/.well-known/core"
            if (probe) {
                send(from, CoapMessage.response(request, CoapCode.CONTENT) {
                    type = CoapMessageType.ACK
                    messageId = request.messageId
                    options {
                        qBlock2(BlockOption(0, true, 0))
                        add(CoapOption(9999, byteArrayOf(1)))
                    }
                })
            }
            probe
        }
        setup.server.resources["/small"] = body(40)

        assertContentEquals(body(40), setup.client.get(setup.server.uri("/small")).payload)

        assertEquals(Capability.UNSUPPORTED, setup.client.known(setup.server.address))
        val detail = setup.fixture.events.filterIsInstance<EndpointEvent.QBlockFallback>().single().detail
        assertTrue(detail.contains("rejected"), detail)
    }

    @Test
    fun aProbeThatFailsOtherwiseFailsEveryRequestWaitingForIt() = runTest {
        val setup = scripted()
        setup.server.script = { _, _ -> true }

        val requests = List(2) { async { runCatching { setup.client.get(setup.server.uri("/small")) } } }
        delay(1.seconds)
        setup.client.endpoint.close()

        val reasons = requests.map { (it.await().exceptionOrNull() as CoapException).reason }
        assertEquals(listOf(CoapException.Reason.CLOSED, CoapException.Reason.CLOSED), reasons)
        assertEquals(1, probes(setup).size)
        assertEquals(null, setup.client.known(setup.server.address))
        assertTrue(setup.client.qBlock!!.support.toString().contains("PROBE"))
    }

    // ---------------------------------------------------------------- forgetting

    @Test
    fun theProbeIsRepeatedOnceItsLifetimeEnds() = runTest {
        val setup = scripted(QBlockClientConfig(QBlockMode.PROBE, capabilityLifetime = 10.seconds))
        setup.server.resources["/small"] = body(40)

        setup.client.get(setup.server.uri("/small"))
        delay(5.seconds)
        setup.client.get(setup.server.uri("/small"))
        delay(10.seconds)
        setup.client.get(setup.server.uri("/small"))

        assertEquals(2, probes(setup).size)
    }

    @Test
    fun rfc7252Section9_1_1AnEndedDtlsSessionForgetsWhatIsKnownAboutThePeer() = runTest {
        val setup = scripted(QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED))
        val session = Endpoint.Secure(SessionId(1), 0, setup.server.address, PeerIdentity.None)
        setup.client.qBlock!!.support.rejected(session, isProtected = false, reason = "4.02", isVerified = true)
        assertEquals(Capability.UNSUPPORTED, setup.client.known(session))
        val transport = setup.client.endpoint.transport as InMemoryTransport
        setup.client.ping(setup.server.uri("/"))

        transport.inject(DatagramEvent.SessionEnded(session, SessionEndReason.CLOSED_BY_PEER))
        delay(1.seconds)

        assertNull(setup.client.known(session))
    }

    @Test
    fun theClientsOfAnEndpointShareWhatItKnowsAndRegisterNothingOfTheirOwn() = runTest {
        val fixture = StackFixture(this)
        val server = QBlockTestServer(fixture.transport(), backgroundScope, { fixture.now })
        server.resources["/small"] = body(40)
        val endpoint = fixture.endpoint()
        val config = CoapClientConfig { preferredBlockSize = 64; qBlock = QBlockClientConfig(QBlockMode.PROBE) }

        // Short-lived clients on a long-lived endpoint, never closed.
        repeat(100) { assertContentEquals(body(40), CoapClient(endpoint, config).get(server.uri("/small")).payload) }

        val probes = fixture.sentBy(endpoint).filter { it.options.path == "/.well-known/core" }
        assertEquals(1, probes.size, "one probe for every client of the endpoint")
        assertEquals(1, endpoint.qBlockCapabilities.size())
        val session = Endpoint.Secure(SessionId(1), 0, server.address, PeerIdentity.None)
        val other = CoapClient(endpoint, config).qBlock!!.support
        other.rejected(session, isProtected = false, reason = "4.02", isVerified = true)
        (endpoint.transport as InMemoryTransport).inject(DatagramEvent.SessionEnded(session, SessionEndReason.CLOSED_BY_PEER))
        delay(1.seconds)
        assertNull(CoapClient(endpoint, config).known(session), "the endpoint forgets for all its clients")
        assertEquals(Capability.SUPPORTED, CoapClient(endpoint, config).known(server.address))
        assertTrue(endpoint.qBlockCapabilities.toString().contains("1024"))
    }

    // ---------------------------------------------------------------- a body without any response

    @Test
    fun rfc9177Section7_2ANonUploadThatGetsNoResponseAtAllForgetsTheProbe() = runTest {
        val setup = scripted()
        setup.server.resources["/small"] = body(40)
        setup.client.get(setup.server.uri("/small"))
        assertEquals(Capability.SUPPORTED, setup.client.known(setup.server.address))
        setup.fixture.network.filter = { it.from != setup.server.address }

        val failure = assertFailsWith<CoapException> { setup.client.put(setup.server.uri("/store"), body(150)) { nonConfirmable() } }

        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, failure.reason)
        assertNull(setup.client.known(setup.server.address), "§7.2: the server may no longer take Q-Block")
        setup.fixture.network.filter = { true }
        setup.client.get(setup.server.uri("/small"))
        assertEquals(2, probes(setup).map { it.messageId }.toSet().size, "the next request probes again")
        assertEquals(Capability.SUPPORTED, setup.client.known(setup.server.address))
    }

    @Test
    fun rfc9177Section7_2ANonDownloadThatGetsNoResponseAtAllForgetsTheProbe() = runTest {
        val setup = scripted()
        setup.server.resources["/small"] = body(40)
        setup.server.resources["/big"] = body(600)
        setup.client.get(setup.server.uri("/small"))
        setup.fixture.network.filter = { it.from != setup.server.address }

        val failure = assertFailsWith<CoapException> { setup.client.get(setup.server.uri("/big")) { nonConfirmable() } }

        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, failure.reason)
        assertNull(setup.client.known(setup.server.address))
        setup.fixture.network.filter = { true }
        assertContentEquals(body(600), setup.client.get(setup.server.uri("/big")).payload)
        assertEquals(2, probes(setup).map { it.messageId }.toSet().size, "the next request probes again")
    }

    @Test
    fun rfc8323Section3_4AClosedConnectionForgetsWhatTheProbeFound() = runTest {
        val fixture = ReliableFixture(this)
        val server = fixture.server { resource("small") { get { CoapResponse.content("small") } } }
        val client = fixture.client(CoapClientConfig { qBlock = QBlockClientConfig(QBlockMode.PROBE, onReliableTransports = true) })
        val peer = Endpoint.Tcp("127.0.0.1", 5683, false)

        assertEquals("small", client.get(fixture.uri("/small")).payloadAsText())
        assertEquals(Capability.UNSUPPORTED, client.known(peer))
        server.close()
        delay(1.seconds)

        assertNull(client.known(peer))
    }

    // ---------------------------------------------------------------- requests that always use RFC 7959

    @Test
    fun qBlockOffSendsNoQBlockOptionAtAll() = runTest {
        val setup = scripted(QBlockClientConfig())
        setup.server.resources["/small"] = body(40)

        setup.client.get(setup.server.uri("/small"))

        assertNull(setup.client.qBlock)
        assertTrue(setup.requests().none { it.hasQBlock() })
    }

    @Test
    fun requestsWithNoResponseObserveOrTheirOwnBlockOptionsUseRfc7959() = runTest {
        val setup = scripted()
        setup.server.resources["/small"] = body(40)
        setup.server.script = { from, request ->
            send(from, CoapMessage.response(request, CoapCode.CONTENT) {
                type = CoapMessageType.ACK
                messageId = request.messageId
            })
            true
        }

        setup.client.get(setup.server.uri("/small")) { options { noResponse(0) } }
        setup.client.get(setup.server.uri("/small")) { options { observe(0) } }
        setup.client.get(setup.server.uri("/small")) { options { block2(BlockOption(0, false, 2)) } }

        assertTrue(setup.requests().none { it.hasQBlock() }, "not even a probe")
    }

    @Test
    fun messageSecurityTurnsQBlockOffUnlessWithMessageSecurityAllowsIt() = runTest {
        val passThrough = object : SimpleClientSecurity {
            override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int) = null
        }
        val off = scripted(QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED), security = passThrough)
        off.server.resources["/big"] = body(300)
        assertContentEquals(body(300), off.client.get(off.server.uri("/big")) { nonConfirmable() }.payload)
        assertTrue(off.requests().none { it.hasQBlock() }, "RFC 7959 under message security by default")
        assertFalse(QBlockClientConfig().withMessageSecurity)

        val on = scripted(QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, withMessageSecurity = true), security = passThrough)
        on.server.resources["/big"] = body(300)
        assertContentEquals(body(300), on.client.get(on.server.uri("/big")) { nonConfirmable() }.payload)
        assertTrue(on.requests().all { it.hasQBlock() }, "withMessageSecurity lets protected requests use Q-Block")
    }

    @Test
    fun adr0008AProbeTheSecurityLayerWillNotSendLeavesTheRequestToItsOwnProtectionAndKeepsNothing() = runTest {
        var installed = false
        // As kcoap-edhoc-oscore's PeerSecurity before a protection is installed: the EDHOC resource goes in the
        // clear, anything else fails closed.
        val gated = object : SimpleClientSecurity {
            override suspend fun protectRequest(
                request: CoapMessage,
                peer: Endpoint,
                maxMessageSize: Int,
            ): ProtectedRequest? {
                if (installed || request.options.path == "/edhoc") return null
                throw MessageSecurityException("No message security installed for $peer")
            }
        }
        val setup = scripted(QBlockClientConfig(QBlockMode.PROBE, withMessageSecurity = true), security = gated)
        setup.server.resources["/edhoc"] = body(300)
        setup.server.resources["/big"] = body(300)
        val peer = setup.server.address

        assertContentEquals(body(300), setup.client.get(setup.server.uri("/edhoc")).payload)
        assertTrue(setup.requests().none { it.hasQBlock() }, "no probe went out, and the request used RFC 7959")
        assertNull(setup.client.known(peer, isProtected = true), "nothing was learnt, so nothing is kept")
        val refused = assertFailsWith<CoapException> { setup.client.get(setup.server.uri("/big")) }
        assertEquals(CoapException.Reason.SECURITY, refused.reason)
        assertIs<MessageSecurityException>(refused.cause)
        assertEquals(listOf("/edhoc"), setup.requests().map { it.options.path }.distinct(), "nothing else went out")

        installed = true
        assertContentEquals(body(300), setup.client.get(setup.server.uri("/big")).payload)
        assertEquals(1, probes(setup).size, "the first request after the protection is installed probes")
        assertEquals(Capability.SUPPORTED, setup.client.known(peer, isProtected = true))
        assertTrue(setup.requests().last().hasQBlock(), "and goes with Q-Block")
    }

    @Test
    fun reliableTransportsUseRfc7959UnlessAllowed() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server { resource("big") { get { CoapResponse.content(body(3000)) } } }
        val client = fixture.client(CoapClientConfig { qBlock = QBlockClientConfig(QBlockMode.PROBE) })

        assertContentEquals(body(3000), client.get(fixture.uri("/big")).payload)
        assertTrue(fixture.sent(byServer = false).none { it.hasQBlock() })

        val allowed = fixture.client(
            CoapClientConfig { qBlock = QBlockClientConfig(QBlockMode.PROBE, onReliableTransports = true) },
        )
        assertContentEquals(body(3000), allowed.get(fixture.uri("/big")).payload)
        val probe = fixture.sent(byServer = false).single { it.hasQBlock() }
        assertEquals("/.well-known/core", probe.options.path, "kcoap's server rejects the probe with 4.02")
    }

    // ---------------------------------------------------------------- configuration

    @Test
    fun theConfigurationIsValidated() {
        assertFailsWith<IllegalArgumentException> { QBlockClientConfig(probePath = "core") }
        assertFailsWith<IllegalArgumentException> { QBlockClientConfig(capabilityLifetime = 0.seconds) }
        val config = QBlockClientConfig(QBlockMode.PROBE)
        assertTrue(config.isEnabled)
        assertTrue(!QBlockClientConfig().isEnabled)
        assertTrue(config.toString().contains("mode=PROBE"))
        assertTrue(CoapClientConfig { qBlock = config }.toString().contains("qBlock=PROBE"))
        assertEquals(TransmissionParameters().maxPayloads, 10)
    }
}
