package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.CoapResource
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.RequestFreshness
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.SecurityRejected
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.coap.stack.TokenGenerator
import dev.kcoap.common.toHex
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogRecord
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.DatagramEvent
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest

/** Resources that ask for fresh requests (RFC 9175 §2.3, ADR 0021), under the message security of [Toy]. */
class RequestFreshnessTest {
    private val secured = CoapServerConfig(security = ServerSide(kids = setOf(1, 2)))

    /** Sends what the test gives it, sealed, so that a test can hold a message back. */
    private class Peer(private val transport: InMemoryTransport, private val server: CoapServer, private val kid: Byte = 1) {
        private var number = 0

        fun seal(
            code: CoapCode,
            path: String,
            type: CoapMessageType = CoapMessageType.CON,
            body: ByteArray = ByteArray(0),
            options: OptionSet.Builder.() -> Unit = {},
        ): CoapMessage {
            number++
            val inner = CoapMessage.request(code) {
                this.type = type
                messageId = number
                token = byteArrayOf(number.toByte())
                options {
                    uriPath(path)
                    options()
                }
                payload = body
            }
            return Toy.seal(inner, CoapCode.POST, byteArrayOf(kid))
        }

        suspend fun deliver(message: CoapMessage) {
            transport.send((server.endpoint.transport as InMemoryTransport).localEndpoint, UdpMessageCodec.encode(message))
        }

        /** The next message that came, as it was on the wire. */
        suspend fun receive(): CoapMessage = UdpMessageCodec.decode((transport.receive() as DatagramEvent.Received).datagram)

        suspend fun exchange(message: CoapMessage): CoapMessage {
            deliver(message)
            return Toy.open(receive())
        }

        suspend fun send(
            code: CoapCode,
            path: String,
            body: ByteArray = ByteArray(0),
            options: OptionSet.Builder.() -> Unit = {},
        ): CoapMessage = exchange(seal(code, path, body = body, options = options))
    }

    private suspend fun StackFixture.peer(server: CoapServer, kid: Byte = 1) = Peer(transport(), server, kid)

    private suspend fun StackFixture.securedClient(
        kid: Byte = 1,
        configure: CoapClientConfig.Builder.() -> Unit = {},
    ): CoapClient = client(CoapClientConfig { security = ClientSide(kid); configure() })

    /** `/lock`, which asks for requests made within 30 s, and counts what reaches its handlers in [handled]. */
    private var handled = 0

    private fun ResourceBuilder.lock(name: String = "lock", within: Duration = 30.seconds, block: ResourceBuilder.() -> Unit = {}) {
        resource(name) {
            freshness = RequestFreshness(within)
            block()
            post {
                handled++
                CoapResponse.changed()
            }
        }
    }

    private fun OptionSet.Builder.returning(echo: ByteArray?) {
        echo?.let { echo(it) }
    }

    // ---------------------------------------------------------------- what is fresh

    @Test
    fun rfc9175Section2_3ARequestWithoutEchoIsNotProcessed() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured) { lock() }
        val client = fixture.securedClient { echoRetry = false }

        val response = client.post(fixture.uri(server, "/lock"))

        assertEquals(CoapCode.UNAUTHORIZED, response.code)
        assertEquals(9, response.options.echo?.size)
        assertEquals(0L, response.options.maxAge, "RFC 7252 §5.9.2: a cache would answer the repeat with it")
        assertEquals(0, handled)
        assertTrue(fixture.traffic.none { it.message?.options?.echo != null }, "RFC 9175 §2.2.1: an Inner option only")
    }

    @Test
    fun rfc9175Section2_3TheClientRepeatsAndTheHandlerRunsOnce() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured) { lock() }
        val client = fixture.securedClient()

        assertEquals(CoapCode.CHANGED, client.post(fixture.uri(server, "/lock")).code)

        assertEquals(1, handled)
        assertEquals(2, fixture.sentBy(client.endpoint).count { it.isRequest })
    }

    @Test
    fun rfc9175Section2_3ARequestHeldBackIsRefusedAndAStaleValueGetsANewOne() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured) { lock(within = 30.seconds) }
        val peer = fixture.peer(server)
        val echo = peer.send(CoapCode.POST, "lock").options.echo
        val held = List(2) { peer.seal(CoapCode.POST, "lock") { returning(echo) } }

        delay(29.seconds)
        assertEquals(CoapCode.CHANGED, peer.exchange(held[0]).code)
        delay(1.seconds)
        val late = peer.exchange(held[1])

        assertEquals(CoapCode.UNAUTHORIZED, late.code)
        assertEquals(1, handled)
        assertFalse(late.options.echo.contentEquals(echo), "RFC 9175 §2.3: a new value")
        assertEquals(CoapCode.CHANGED, peer.send(CoapCode.POST, "lock") { returning(late.options.echo) }.code)
    }

    @Test
    fun rfc9175Section2_3AValueOfAnotherResourceIsRefused() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured) {
            lock("front")
            lock("back")
        }
        val peer = fixture.peer(server)
        val echo = peer.send(CoapCode.POST, "front").options.echo

        assertEquals(CoapCode.UNAUTHORIZED, peer.send(CoapCode.POST, "back") { returning(echo) }.code)
        assertEquals(CoapCode.UNAUTHORIZED, peer.send(CoapCode.POST, "back") { returning(ByteArray(9)) }.code, "made up")
        assertEquals(0, handled)
        assertEquals(CoapCode.CHANGED, peer.send(CoapCode.POST, "front") { returning(echo) }.code)
    }

    @Test
    fun rfc9175Section2_3ClientsMayShareAValue() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured) { lock() }
        val first = fixture.peer(server, kid = 1)
        val second = fixture.peer(server, kid = 2)

        val echo = first.send(CoapCode.POST, "lock").options.echo

        assertContentEquals(echo, second.send(CoapCode.POST, "lock").options.echo, "one while it is young, for everybody")
        assertEquals(CoapCode.CHANGED, second.send(CoapCode.POST, "lock") { returning(echo) }.code)
        assertEquals(CoapCode.CHANGED, first.send(CoapCode.POST, "lock") { returning(echo) }.code)
        assertEquals(CoapCode.CHANGED, first.send(CoapCode.POST, "lock") { returning(echo) }.code, "§2.4 item 1: and more than once")
    }

    @Test
    fun rfc9175Section2_3AnUnprotectedRequestIsNeverFreshAndGetsNoEcho() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured) { lock { access = AccessPolicy.Public } }
        val good = fixture.peer(server).send(CoapCode.POST, "lock").options.echo!!
        val client = fixture.client()

        for (echo in listOf(null, good)) {
            val response = client.post(fixture.uri(server, "/lock")) { options { returning(echo) } }
            assertEquals(CoapCode.UNAUTHORIZED, response.code)
            assertTrue(response.options.isEmpty(), "${response.options}")
        }

        assertEquals(0, handled, "anyone on the path can put a value into an unprotected request")
        assertEquals(3, fixture.events.count { it is SecurityRejected && it.reason == SecurityRejected.Reason.REQUEST_NOT_FRESH })
    }

    @Test
    fun rfc9175Section2_3AnUnprotectedRequestOnAConnectionGetsNoEcho() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server { lock() }

        val response = fixture.client().post(fixture.uri("/lock"))

        assertEquals(CoapCode.UNAUTHORIZED, response.code)
        assertNull(response.options.echo)
        assertEquals(0, handled)
    }

    @Test
    fun rfc9175Section2_3ATlsConnectionIsProtected() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server(port = 5684, scheme = CoapScheme.COAPS_TCP) { lock() }

        val response = fixture.client().post(fixture.uri("/lock", port = 5684, scheme = CoapScheme.COAPS_TCP))

        assertEquals(CoapCode.CHANGED, response.code, "whether or not the client has a certificate")
        assertEquals(1, handled)
        assertEquals(1, fixture.sent(CoapCode.UNAUTHORIZED).count { it.options.echo != null })
    }

    // ---------------------------------------------------------------- what is covered

    private class Anything(override val freshness: RequestFreshness?) : CoapResource("any") {
        override suspend fun handle(context: RequestContext): CoapResponse = CoapResponse.changed()
    }

    @Test
    fun rfc9175Section2_4GettingIsNotCoveredByDefault() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured) { add(Anything(RequestFreshness(30.seconds))) }
        val peer = fixture.peer(server)
        val custom = CoapCode.of(0, 9)
        val methods = listOf(
            CoapCode.GET, CoapCode.FETCH, CoapCode.POST, CoapCode.PUT, CoapCode.DELETE, CoapCode.PATCH, CoapCode.IPATCH, custom,
        )

        val free = methods.filter { peer.send(it, "any").code == CoapCode.CHANGED }

        assertEquals(listOf(CoapCode.GET, CoapCode.FETCH), free)
    }

    @Test
    fun namedMethodsAreCoveredOnly() = runTest {
        val fixture = StackFixture(this)
        val named = mutableSetOf(CoapCode.GET)
        val freshness = RequestFreshness(30.seconds, named)
        named += CoapCode.POST
        val server = fixture.server(secured) { add(Anything(freshness)) }
        val peer = fixture.peer(server)

        assertEquals(CoapCode.UNAUTHORIZED, peer.send(CoapCode.GET, "any").code)
        assertEquals(CoapCode.CHANGED, peer.send(CoapCode.POST, "any").code)
    }

    @Test
    fun childrenInheritAndNotRequiredEndsIt() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured) {
            freshness = RequestFreshness(30.seconds)
            resource("inherits") {
                post { CoapResponse.changed() }
                resource("own") {
                    freshness = RequestFreshness(5.seconds)
                    post { CoapResponse.changed() }
                }
                resource("free") {
                    freshness = RequestFreshness.NotRequired
                    resource("below") { post { CoapResponse.changed() } }
                }
            }
        }
        val peer = fixture.peer(server)
        suspend fun post(echo: ByteArray?, path: String) = peer.send(CoapCode.POST, path) { returning(echo) }

        val inherited = post(null, "inherits").options.echo
        assertNotNull(inherited)
        assertEquals(CoapCode.CHANGED, post(inherited, "inherits").code)
        assertEquals(CoapCode.UNAUTHORIZED, post(inherited, "inherits/own").code, "its own setting has its own values")
        assertEquals(CoapCode.CHANGED, post(null, "inherits/free/below").code)
        assertEquals(CoapCode.NOT_FOUND, post(null, "inherits/missing").code, "nothing there needs to be fresh")
    }

    @Test
    fun discoveryStaysOpenWhenTheRootCoversGet() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured) {
            freshness = RequestFreshness(30.seconds, setOf(CoapCode.GET))
            resource("open") {
                access = AccessPolicy.Public
                get { CoapResponse.content("x") }
            }
        }

        assertEquals(listOf("/open"), fixture.client().discover(fixture.uri(server)).map { it.target })
    }

    @Test
    fun aFreshnessThatMakesNoSenseIsRefused() {
        assertFailsWith<IllegalArgumentException> { RequestFreshness(Duration.ZERO) }
        assertFailsWith<IllegalArgumentException> { RequestFreshness((-1).seconds) }
        assertFailsWith<IllegalArgumentException> { RequestFreshness(1.seconds, setOf(CoapCode.CONTENT)) }
        assertEquals("RequestFreshness(within=30s, methods=all but GET and FETCH)", RequestFreshness(30.seconds).toString())
        assertEquals("RequestFreshness(within=30s, methods=[0.03 PUT])", RequestFreshness(30.seconds, setOf(CoapCode.PUT)).toString())
    }

    /** Fails closed, as an access policy that throws does. */
    @Test
    fun aFreshnessThatThrowsServesNobody() = runTest {
        val fixture = StackFixture(this)
        val broken = object : CoapResource("broken") {
            override val freshness: RequestFreshness get() = error("no configuration")

            override suspend fun handle(context: RequestContext): CoapResponse {
                handled++
                return CoapResponse.changed()
            }
        }
        val server = fixture.server(secured) { add(broken) }

        assertEquals(CoapCode.INTERNAL_SERVER_ERROR, fixture.peer(server).send(CoapCode.GET, "broken").code)

        assertEquals(0, handled)
    }

    @Test
    fun adr0021ThePolicyDecidesFirst() = runTest {
        val fixture = StackFixture(this)
        var isWelcome = false
        val server = fixture.server(secured) { lock { access = AccessPolicy { isWelcome } } }
        val peer = fixture.peer(server)

        val refused = peer.send(CoapCode.POST, "lock")
        assertEquals(CoapCode.FORBIDDEN, refused.code)
        assertNull(refused.options.echo, "a refused caller learns nothing about what the resource asks for")

        isWelcome = true
        val echo = assertNotNull(peer.send(CoapCode.POST, "lock").options.echo)
        isWelcome = false
        assertEquals(CoapCode.FORBIDDEN, peer.send(CoapCode.POST, "lock") { returning(echo) }.code, "asked again for the repeat")
        assertEquals(0, handled)
    }

    @Test
    fun rfc9175AppendixAExpireEchoValuesRefusesOlderRequests() = runTest {
        val fixture = StackFixture(this)
        lateinit var child: CoapResource
        val server = fixture.server(secured) {
            lock(within = Duration.INFINITE) { child = resource("bolt") { post { CoapResponse.changed() } } }
        }
        val lock = server.root.child("lock")!!
        val peer = fixture.peer(server)

        for (governedBy in listOf(lock, child)) {
            val echo = peer.send(CoapCode.POST, "lock").options.echo
            delay(3600.seconds)
            assertEquals(CoapCode.CHANGED, peer.send(CoapCode.POST, "lock") { returning(echo) }.code)

            governedBy.expireEchoValues()

            val refused = peer.send(CoapCode.POST, "lock") { returning(echo) }
            assertEquals(CoapCode.UNAUTHORIZED, refused.code)
            assertEquals(CoapCode.CHANGED, peer.send(CoapCode.POST, "lock") { returning(refused.options.echo) }.code)
        }
        server.root.expireEchoValues()
        assertEquals(1, lock.echoValues.size, "nothing governs the root, so nothing is expired")
    }

    // ---------------------------------------------------------------- blocks

    private fun OptionSet.Builder.block(number: Long, more: Boolean, echo: ByteArray?) {
        block1(BlockOption(number, more, BlockOption.sizeExponentFor(64)))
        returning(echo)
    }

    @Test
    fun rfc9175Section2_3AnUploadCostsOneRoundTripMore() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured) { lock() }
        val client = fixture.securedClient { preferredBlockSize = 64 }

        repeat(2) { assertEquals(CoapCode.CHANGED, client.post(fixture.uri(server, "/lock"), ByteArray(4 * 64)).code) }

        assertEquals(2, handled)
        assertEquals(9, fixture.sentBy(client.endpoint).count { it.isRequest }, "one more than the 4 blocks of each")
        assertEquals(1, fixture.events.count { it is SecurityRejected }, "the second upload starts with a value")
    }

    /** Every block goes past the check, so the handler of a body in pieces starts once the first one is fresh (ADR 0032). */
    @Test
    fun aBodyInPiecesReachesItsHandlerOnlyFresh() = runTest {
        val fixture = StackFixture(this)
        val bodies = mutableListOf<ByteArray>()
        var starts = 0
        val server = fixture.server(
            CoapServerConfig(
                security = ServerSide(kids = setOf(1)),
                qBlock = QBlockServerConfig(isEnabled = true, withMessageSecurity = true),
            ),
        ) {
            resource("lock") {
                freshness = RequestFreshness(within = 30.seconds)
                putStreamed(maxSize = 1000) { body ->
                    starts++
                    bodies += body.toList().reduce(ByteArray::plus)
                    CoapResponse.changed()
                }
            }
        }
        val body = Random(1).nextBytes(300)
        for (mode in listOf(QBlockMode.OFF, QBlockMode.ASSUME_SUPPORTED)) {
            val client = fixture.securedClient {
                preferredBlockSize = 64
                qBlock = QBlockClientConfig(mode, withMessageSecurity = true)
            }
            assertEquals(CoapCode.CHANGED, client.put(fixture.uri(server, "/lock"), body.asBodySource()).code, "$mode")
        }
        assertEquals(2, starts)
        bodies.forEach { assertContentEquals(body, it) }
    }

    /**
     * A handler that asks for an Echo value itself, as an EDHOC resource does (RFC 9528 Appendix A.2), asks when the
     * server has the whole body and is done with its blocks. The last one alone says nothing then, so all go again, once.
     */
    @Test
    fun anUploadToAHandlerThatAsksForItsEchoItselfGoesAgainWithTheValue() = runTest {
        val fixture = StackFixture(this)
        val bodies = mutableListOf<ByteArray>()
        var answers = 0
        val server = fixture.server {
            resource("asks") {
                post {
                    answers++
                    if (options.echo.contentEquals(byteArrayOf(7))) {
                        bodies += payload
                        CoapResponse.changed()
                    } else {
                        CoapResponse.error(CoapCode.UNAUTHORIZED).withOptions { echo(byteArrayOf(7)) }
                    }
                }
            }
            resource("never") {
                post { CoapResponse.error(CoapCode.UNAUTHORIZED).withOptions { echo(byteArrayOf(answers++.toByte())) } }
            }
        }
        val client = fixture.client(CoapClientConfig { preferredBlockSize = 64 })
        val body = ByteArray(200) { it.toByte() }

        assertEquals(CoapCode.CHANGED, client.post(fixture.uri(server, "/asks"), body).code)
        assertContentEquals(body, bodies.single())
        assertEquals(2, answers)
        val requests = fixture.sentBy(client.endpoint).filter { it.isRequest }
        val blocks = requests.map { it.options.block1?.number to it.options.echo?.toList() }
        val echo = listOf<Byte>(7)
        val first = listOf(0L to null, 1L to null, 2L to null, 3L to null, 3L to echo)
        assertEquals(first + (0L..3L).map { it to echo }, blocks)

        // One that takes no value at all gets the body twice, and its last answer is the client's.
        answers = 0
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, client.post(fixture.uri(server, "/never"), body).code)
        assertEquals(2, answers)
    }

    /** The same with Q-Block1 (RFC 9177 §4.3), whose server answers each block of a body it is done with as it answered that. */
    @Test
    fun aQBlockUploadToAHandlerThatAsksForItsEchoItselfGoesAgainToo() = runTest {
        for (isConfirmable in listOf(true, false)) {
            val fixture = StackFixture(this)
            val bodies = mutableListOf<ByteArray>()
            var answers = 0
            val server = fixture.server(CoapServerConfig(qBlock = QBlockServerConfig(isEnabled = true))) {
                resource("asks") {
                    post {
                        answers++
                        if (options.echo.contentEquals(byteArrayOf(7))) {
                            bodies += payload
                            CoapResponse.changed()
                        } else {
                            CoapResponse.error(CoapCode.UNAUTHORIZED).withOptions { echo(byteArrayOf(7)) }
                        }
                    }
                }
                resource("never") {
                    post { CoapResponse.error(CoapCode.UNAUTHORIZED).withOptions { echo(byteArrayOf(answers++.toByte())) } }
                }
            }
            val client = fixture.client(
                CoapClientConfig {
                    preferredBlockSize = 64
                    qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED)
                },
            )
            val body = ByteArray(200) { it.toByte() }
            suspend fun post(path: String) = client.post(fixture.uri(server, path), body) {
                this.isConfirmable = isConfirmable
            }

            assertEquals(CoapCode.CHANGED, post("/asks").code, "confirmable=$isConfirmable")
            assertContentEquals(body, bodies.single())
            assertEquals(2, answers)

            answers = 0
            assertEquals(CoapCode.UNAUTHORIZED, post("/never").code)
            assertEquals(2, answers, "one that takes no value gets the body twice")
        }
    }

    /** As without Q-Block: OSCORE asks once after a restart (RFC 8613 Appendix B.1.2), and then the resource. */
    @Test
    fun aRequestWithQBlockAnswersTwoLayersThatAskForAnEcho() = runTest {
        for (isConfirmable in listOf(true, false)) {
            for (size in listOf(10, 3000)) {
                val fixture = StackFixture(this)
                var handled = 0
                val security = ServerSide(challengeFirst = true)
                val qBlock = QBlockServerConfig(isEnabled = true, withMessageSecurity = true)
                val server = fixture.server(CoapServerConfig(security = security, qBlock = qBlock)) {
                    resource("asks") {
                        post {
                            if (options.echo.contentEquals(byteArrayOf(7))) {
                                handled++
                                CoapResponse.changed()
                            } else {
                                CoapResponse.error(CoapCode.UNAUTHORIZED).withOptions { echo(byteArrayOf(7)) }
                            }
                        }
                    }
                }
                val client = fixture.securedClient {
                    this.qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, withMessageSecurity = true)
                }

                val response = client.post(fixture.uri(server, "/asks"), ByteArray(size)) {
                    this.isConfirmable = isConfirmable
                }

                assertEquals(CoapCode.CHANGED, response.code, "confirmable=$isConfirmable, $size bytes")
                assertEquals(1, handled)
            }
        }
    }

    /** RFC 7959 §2.9.3: a 4.13 that names a block size is a hint for the whole upload, also when all blocks go again. */
    @Test
    fun anUploadThatGoesAgainWithTheValueKeepsTheBlockSizeOfTheServer() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        val echo = byteArrayOf(7)
        val held = mutableListOf<Long>()
        val bodies = mutableListOf<List<Long>>()
        fixture.scripted(transport) { request ->
            val block = request.options.block1!!
            if (block.number == 0L) held.clear()
            val code = when {
                block.size > 64 -> CoapCode.REQUEST_ENTITY_TOO_LARGE
                block.number != held.size.toLong() -> CoapCode.REQUEST_ENTITY_INCOMPLETE
                block.more -> CoapCode.CONTINUE
                request.options.echo.contentEquals(echo) -> CoapCode.CHANGED
                else -> CoapCode.UNAUTHORIZED
            }
            if (code == CoapCode.CONTINUE) held += block.number
            if (code == CoapCode.CHANGED) bodies += held + block.number
            // Like a server that asks once it has the whole body, and is done with its blocks then.
            if (!block.more) held.clear()
            CoapMessage.response(request, code) {
                options {
                    block1(BlockOption(block.number, block.more, minOf(block.sizeExponent, 2)))
                    if (code == CoapCode.UNAUTHORIZED) echo(echo)
                }
            }
        }

        val response = fixture.client().post(transport.uri(), ByteArray(2000))

        assertEquals(CoapCode.CHANGED, response.code)
        assertEquals(listOf((0L..31L).toList()), bodies)
    }

    @Test
    fun rfc9175Section2_3AnUploadOutlivesTheWindow() = runTest {
        val fixture = StackFixture(this)
        var received: ByteArray? = null
        val server = fixture.server(secured) {
            resource("firmware") {
                freshness = RequestFreshness(within = 10.seconds)
                put {
                    handled++
                    received = payload
                    CoapResponse.changed()
                }
            }
        }
        val body = Random(1).nextBytes(1000)
        val client = fixture.securedClient { preferredBlockSize = 64 }
        fixture.network.conditions = LinkConditions(latency = 500.milliseconds)

        assertEquals(CoapCode.CHANGED, client.put(fixture.uri(server, "/firmware"), body).code)

        assertTrue(fixture.now > 15.seconds, "${fixture.now}")
        assertContentEquals(body, received)
        assertEquals(1, handled)
    }

    @Test
    fun aStaleFirstBlockOpensNoUpload() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured) { lock() }
        val peer = fixture.peer(server)

        val refused = peer.send(CoapCode.POST, "lock", ByteArray(64)) { block(0, true, null) }

        assertEquals(CoapCode.UNAUTHORIZED, refused.code)
        assertEquals(0, server.stats().block1Transfers)
        assertEquals(CoapCode.CONTINUE, peer.send(CoapCode.POST, "lock", ByteArray(64)) { block(0, true, refused.options.echo) }.code)
        assertEquals(1, server.stats().block1Transfers)
    }

    /**
     * RFC 9175 §3.5.1 in the time OSCORE's replay window does not know: the attacker holds back block 1 of an upload the
     * client gave up, and delivers it in the next one with the same options. Unchecked, the server would take it for the
     * genuine block 1, and run the handler on a body of both.
     */
    @Test
    fun aHeldBackBlockNeverEntersANewerUpload() = runTest {
        val fixture = StackFixture(this)
        var received = ""
        val server = fixture.server(secured) {
            resource("orders") {
                freshness = RequestFreshness(within = 30.seconds)
                post {
                    received = payload.decodeToString()
                    CoapResponse.changed()
                }
            }
        }
        val peer = fixture.peer(server)
        fun blockOf(letter: Char, number: Long, echo: ByteArray?) =
            peer.seal(CoapCode.POST, "orders", body = ByteArray(64) { letter.code.toByte() }) { block(number, number < 2, echo) }
        val old = peer.send(CoapCode.POST, "orders").options.echo
        val held = blockOf('A', 1, old)
        delay(60.seconds)

        val echo = peer.send(CoapCode.POST, "orders").options.echo
        assertEquals(CoapCode.CONTINUE, peer.exchange(blockOf('B', 0, echo)).code)
        assertEquals(CoapCode.UNAUTHORIZED, peer.exchange(held).code)
        assertEquals(CoapCode.CONTINUE, peer.exchange(blockOf('B', 1, echo)).code, "the upload goes on")
        assertEquals(CoapCode.CHANGED, peer.exchange(blockOf('B', 2, echo)).code)

        assertEquals("B".repeat(192), received)
    }

    /** The price of comparing repeats: the held-back block of a client that sends each block without a value first. */
    @Test
    fun aHeldBackBlockWithoutAValueEndsANewerUploadAtMost() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured) { lock() }
        val peer = fixture.peer(server)
        val held = peer.seal(CoapCode.POST, "lock", body = ByteArray(64) { 1 }) { block(1, true, null) }
        delay(60.seconds)
        val echo = peer.send(CoapCode.POST, "lock").options.echo
        assertEquals(CoapCode.CONTINUE, peer.send(CoapCode.POST, "lock", ByteArray(64)) { block(0, true, echo) }.code)

        assertEquals(CoapCode.UNAUTHORIZED, peer.exchange(held).code)

        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, peer.send(CoapCode.POST, "lock", ByteArray(64)) { block(1, true, echo) }.code)
        assertEquals(0, handled)
        assertEquals(0, server.stats().block1Transfers)
    }

    /**
     * libcoap 4.3.5b, asked to send a later block again with an Echo value, sends the payload of the first block under its
     * number. The handler must not run on that.
     */
    @Test
    fun aLaterBlockRepeatedWithAnotherPayloadEndsTheUpload() = runTest {
        val fixture = StackFixture(this)
        val received = mutableListOf<String>()
        val server = fixture.server(secured) {
            resource("orders") {
                freshness = RequestFreshness(within = 30.seconds)
                post {
                    received += payload.decodeToString()
                    CoapResponse.changed()
                }
            }
        }
        val peer = fixture.peer(server)
        suspend fun send(letter: Char, number: Long, echo: ByteArray?) =
            peer.send(CoapCode.POST, "orders", ByteArray(64) { letter.code.toByte() }) { block(number, number < 2, echo) }
        val echo = send('A', 0, null).options.echo
        assertEquals(CoapCode.CONTINUE, send('A', 0, echo).code)
        assertEquals(CoapCode.UNAUTHORIZED, send('B', 1, null).code)

        val wrong = send('A', 1, echo)

        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, wrong.code)
        assertEquals("Block 1 was repeated with another payload", wrong.payloadAsText())
        assertEquals(0, server.stats().block1Transfers)

        // A client that repeats each block as it was gets through, however often it is asked.
        for ((number, letter) in listOf('A', 'B', 'C').withIndex()) {
            repeat(2) { assertEquals(CoapCode.UNAUTHORIZED, send(letter, number.toLong(), null).code) }
            assertEquals(if (number < 2) CoapCode.CONTINUE else CoapCode.CHANGED, send(letter, number.toLong(), echo).code)
        }
        // So does one that was asked in the middle and goes on with the value: only the repeat is compared.
        assertEquals(CoapCode.CONTINUE, send('D', 0, echo).code)
        assertEquals(CoapCode.UNAUTHORIZED, send('E', 1, null).code)
        assertEquals(CoapCode.CONTINUE, send('E', 1, echo).code)
        assertEquals(CoapCode.CHANGED, send('F', 2, echo).code)
        assertEquals(listOf("ABC", "DEF").map { body -> body.map { "$it".repeat(64) }.joinToString("") }, received)
    }

    /**
     * On TLS nothing is kept free for the Echo value, so a request or a block may fit its message only without it. Then the
     * body goes in blocks that leave room for the value.
     */
    @Test
    fun anEchoValueFindsRoomInARequestThatFillsItsMessage() = runTest {
        val fixture = ReliableFixture(this)
        val received = mutableListOf<Int>()
        val limited = fixture.endpointConfig(ReliableTransportConfig(maxMessageSize = 1152))
        fixture.server(port = 5684, scheme = CoapScheme.COAPS_TCP, endpointConfig = limited) {
            resource("log") {
                freshness = RequestFreshness(within = 30.seconds)
                post {
                    received += payload.size
                    CoapResponse.changed()
                }
            }
        }
        // Tokens as long as they get: shorter ones leave a block a few bytes, which the value may fit.
        val longTokens = fixture.endpointConfig().toBuilder().apply { tokenGenerator = TokenGenerator.random(random = Random(4)) }.build()
        val client = fixture.client(endpointConfig = longTokens)
        suspend fun post(size: Int, padding: Int) = client.post(
            fixture.uri("/log?" + "p".repeat(padding), port = 5684, scheme = CoapScheme.COAPS_TCP), ByteArray(size),
        ).code

        val sizes = (1110..1152).toList()
        for (size in sizes) assertEquals(CoapCode.CHANGED, post(size, padding = 1), "$size bytes")
        assertEquals(sizes, received, "each once")

        for (padding in 90..130) assertEquals(CoapCode.CHANGED, post(3000, padding), "a query of $padding bytes")
        assertEquals(41, received.count { it == 3000 })
    }

    @Test
    fun rfc9177Section4_1ACoveredUploadFallsBackFromQBlock() = runTest {
        val fixture = StackFixture(this)
        var received: ByteArray? = null
        val offered = QBlockServerConfig(isEnabled = true, withMessageSecurity = true)
        val server = fixture.server(CoapServerConfig(security = ServerSide(), qBlock = offered)) {
            resource("firmware") {
                freshness = RequestFreshness(within = 30.seconds)
                put {
                    handled++
                    received = payload
                    CoapResponse.changed()
                }
            }
        }
        val body = Random(2).nextBytes(3000)
        for (mode in listOf(QBlockMode.PROBE, QBlockMode.ASSUME_SUPPORTED)) {
            for (isConfirmable in listOf(true, false)) {
                handled = 0
                received = null
                fixture.events.clear()
                val client = fixture.securedClient { qBlock = QBlockClientConfig(mode, withMessageSecurity = true) }

                val response = client.put(fixture.uri(server, "/firmware"), body) { this.isConfirmable = isConfirmable }

                assertEquals(CoapCode.CHANGED, response.code, "$mode, confirmable=$isConfirmable")
                assertContentEquals(body, received)
                assertEquals(1, handled)
                assertEquals(1, fixture.events.count { it is EndpointEvent.QBlockFallback }, "$mode, confirmable=$isConfirmable")
            }
        }
    }

    /** Nobody vouches for a Reset to a protected request (ADR 0008), so for one the client could not send a POST again. */
    @Test
    fun rfc9177Section4_1ACoveredPostFallsBackFromQBlockToo() = runTest {
        val offered = QBlockServerConfig(isEnabled = true, withMessageSecurity = true)
        for (mode in listOf(QBlockMode.PROBE, QBlockMode.ASSUME_SUPPORTED)) {
            for (isConfirmable in listOf(true, false)) {
                for (size in listOf(10, 3000)) {
                    val fixture = StackFixture(this)
                    val received = mutableListOf<Int>()
                    val server = fixture.server(CoapServerConfig(security = ServerSide(), qBlock = offered)) {
                        resource("lock") {
                            freshness = RequestFreshness(within = 30.seconds)
                            post {
                                received += payloadSize
                                CoapResponse.changed()
                            }
                        }
                    }
                    val client = fixture.securedClient { qBlock = QBlockClientConfig(mode, withMessageSecurity = true) }

                    val response = client.post(fixture.uri(server, "/lock"), ByteArray(size)) {
                        this.isConfirmable = isConfirmable
                    }

                    assertEquals(CoapCode.CHANGED, response.code, "$mode, confirmable=$isConfirmable, $size bytes")
                    assertEquals(listOf(size), received)
                }
            }
        }
    }

    @Test
    fun rfc9177Section4_1ACoveredDownloadAndObservationFallBackFromQBlock() = runTest {
        val body = Random(3).nextBytes(3000)
        for (mode in listOf(QBlockMode.PROBE, QBlockMode.ASSUME_SUPPORTED)) {
            for (isConfirmable in listOf(true, false)) {
                val fixture = StackFixture(this)
                lateinit var log: ObservableResource
                val offered = QBlockServerConfig(isEnabled = true, withMessageSecurity = true)
                val server = fixture.server(CoapServerConfig(security = ServerSide(), qBlock = offered)) {
                    log = resource("log") {
                        freshness = RequestFreshness(within = 30.seconds, setOf(CoapCode.GET))
                        observable()
                        get { CoapResponse.content(body + "${++handled}".encodeToByteArray()) }
                    }
                }
                val uri = fixture.uri(server, "/log")
                suspend fun client() = fixture.securedClient { qBlock = QBlockClientConfig(mode, withMessageSecurity = true) }
                val case = "$mode, confirmable=$isConfirmable"

                handled = 0
                assertEquals(3001, client().get(uri) { this.isConfirmable = isConfirmable }.payload.size, case)
                assertEquals(1, handled, case)
                assertEquals(1, fixture.events.count { it is SecurityRejected }, "$case: Q-Block is no way around the check")

                val received = async { client().observe(uri) { this.isConfirmable = isConfirmable }.take(2).toList() }
                delay(60.seconds)
                assertEquals(2, fixture.events.count { it is SecurityRejected }, case)
                log.notifyObservers()
                assertEquals(listOf("2", "3"), received.await().map { it.payload.drop(3000).toByteArray().decodeToString() }, case)
            }
        }
    }

    /** `/log`, whose large body only fresh requests get, read with [method]. */
    private fun ResourceBuilder.log(method: CoapCode) = resource("log") {
        freshness = RequestFreshness(within = 30.seconds, setOf(method))
        on(method) {
            handled++
            CoapResponse.content("line $handled ".repeat(300))
        }
    }

    private fun OptionSet.Builder.wants(number: Long, echo: ByteArray? = null) {
        block2(BlockOption(number, false, BlockOption.sizeExponentFor(256)))
        returning(echo)
    }

    @Test
    fun laterBlocksOfAKeptRepresentationNeedNoEcho() = runTest {
        for (method in listOf(CoapCode.GET, CoapCode.POST)) {
            val fixture = StackFixture(this)
            handled = 0
            val server = fixture.server(secured) { log(method) }
            val peer = fixture.peer(server)
            val echo = peer.send(method, "log").options.echo
            assertEquals(CoapCode.CONTENT, peer.send(method, "log") { wants(0, echo) }.code)
            delay(60.seconds)

            val later = peer.send(method, "log") { wants(1) }

            assertEquals(CoapCode.CONTENT, later.code, "$method")
            assertEquals(1L, later.options.block2?.number)
            assertEquals(1, handled, "it comes from what the fresh request got")
        }
    }

    @Test
    fun aStaleLaterBlockNeverRunsTheHandler() = runTest {
        for ((method, refusal) in listOf(CoapCode.GET to CoapCode.UNAUTHORIZED, CoapCode.POST to CoapCode.REQUEST_ENTITY_INCOMPLETE)) {
            val fixture = StackFixture(this)
            handled = 0
            val server = fixture.server(secured) { log(method) }
            val peer = fixture.peer(server)
            val echo = peer.send(method, "log").options.echo
            peer.send(method, "log") { wants(0, echo) }
            delay(server.endpoint.parameters.exchangeLifetime + 1.seconds)

            assertEquals(refusal, peer.send(method, "log") { wants(1, echo) }.code, "$method")

            assertEquals(1, handled)
        }
    }

    @Test
    fun aDownloadOfACoveredGetComesWhole() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured) { log(CoapCode.GET) }

        assertEquals("line 1 ".repeat(300), fixture.securedClient().get(fixture.uri(server, "/log")).payloadAsText())

        assertEquals(1, fixture.events.count { it is SecurityRejected }, "one round trip more, whatever the size")
    }

    // ---------------------------------------------------------------- observations

    /** `/state`, whose registrations must be fresh. */
    private fun ResourceBuilder.state(): ObservableResource = resource("state") {
        freshness = RequestFreshness(within = 30.seconds, setOf(CoapCode.GET))
        observable()
        get { CoapResponse.content("${++handled}") }
    }

    @Test
    fun rfc7641Section4_2NotificationsNeedNoEcho() = runTest {
        val fixture = StackFixture(this)
        lateinit var state: ObservableResource
        val server = fixture.server(secured) { state = state() }
        val received = async { fixture.securedClient().observe(fixture.uri(server, "/state")).take(3).toList() }

        repeat(3) {
            delay(60.seconds)
            state.notifyObservers()
        }

        assertEquals(listOf("1", "2", "3"), received.await().map { it.payloadAsText() })
        val refused = fixture.events.filterIsInstance<SecurityRejected>()
        assertEquals(2, refused.size, "the registration and the deregistration")
    }

    @Test
    fun rfc7641Section3_6AStaleDeregistrationEndsTheObservation() = runTest {
        val overUdp = StackFixture(this)
        val udpServer = overUdp.server(secured) { state() }
        // A connection has no Reset, so there nothing else would end it (RFC 8323 §7.4).
        val overTls = ReliableFixture(this)
        val tlsServer = overTls.server(port = 5684, scheme = CoapScheme.COAPS_TCP) { state() }
        val targets = listOf(
            Triple(udpServer, overUdp.securedClient(), overUdp.uri(udpServer, "/state")),
            Triple(tlsServer, overTls.client(), overTls.uri("/state", port = 5684, scheme = CoapScheme.COAPS_TCP)),
        )
        for ((server, client, uri) in targets) {
            handled = 0
            val observation = backgroundScope.launch { client.observe(uri).collect() }
            delay(60.seconds)
            assertEquals(1, server.stats().observers)

            observation.cancelAndJoin()
            delay(1.seconds)

            assertEquals(0, server.stats().observers, uri)
            assertEquals(1, handled, "a request that ends an observation runs no handler unless it is fresh")
        }
        val removed = (overUdp.events + overTls.events).filterIsInstance<EndpointEvent.ObserverRemoved>()
        assertEquals(List(2) { EndpointEvent.ObserverRemoved.Reason.DEREGISTERED }, removed.map { it.reason })
    }

    // ---------------------------------------------------------------- how it is answered

    @Test
    fun rfc7252Section4_5ADuplicateGetsTheSameAnswer() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured) { lock() }
        val peer = fixture.peer(server)
        val request = peer.seal(CoapCode.POST, "lock")

        val first = peer.exchange(request)
        server.root.child("lock")!!.expireEchoValues()
        val second = peer.exchange(request)

        assertContentEquals(first.options.echo, second.options.echo, "the copy was not processed again")
        assertEquals(1, fixture.events.count { it is SecurityRejected })
    }

    @Test
    fun aSeparateChallengeIsConfirmable() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured, fixture.endpointConfig(separateResponseDelay = 100.milliseconds)) {
            lock {
                access = AccessPolicy {
                    delay(1.seconds)
                    true
                }
            }
        }
        val client = fixture.securedClient()

        assertEquals(CoapCode.CHANGED, client.post(fixture.uri(server, "/lock")).code)

        val challenge = fixture.sentBy(server.endpoint).first { it.isResponse }
        assertEquals(CoapMessageType.CON, challenge.type, "a lost one is sent again: the peer is not one whose address is in doubt")
        assertEquals(1, handled)
    }

    @Test
    fun rfc7967Section2_1NoResponseDoesNotHideTheChallenge() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(secured) { lock() }
        val peer = fixture.peer(server)

        for (type in listOf(CoapMessageType.CON, CoapMessageType.NON)) {
            for (noResponse in listOf(8, 26)) {
                handled = 0
                val refused = peer.exchange(peer.seal(CoapCode.POST, "lock", type) { noResponse(noResponse) })
                assertEquals(CoapCode.UNAUTHORIZED, refused.code, "$type with $noResponse could never be served without it")
                assertEquals(0, handled)

                fixture.events.clear()
                peer.deliver(
                    peer.seal(CoapCode.POST, "lock", type) {
                        noResponse(noResponse)
                        returning(refused.options.echo)
                    },
                )
                delay(1.seconds)
                assertEquals(1, handled)
                val completed = fixture.events.filterIsInstance<EndpointEvent.RequestCompleted>().single()
                assertEquals(CoapCode.CHANGED to (noResponse == 26), completed.responseCode to completed.isSuppressed)
                if (type == CoapMessageType.CON || noResponse == 8) peer.receive()
            }
        }
    }

    @Test
    fun theEventNamesTheReasonAndNothingSecretIsLogged() = runTest {
        val fixture = StackFixture(this)
        val records = mutableListOf<LogRecord>()
        val logs = LoggerFactory(LogConfig.build { level = LogLevel.DEBUG; sink = LogSink { records += it } })
        val server = fixture.server(secured, fixture.endpointConfig().toBuilder().apply { loggerFactory = logs }.build()) { lock() }
        val transport = fixture.transport()
        val peer = Peer(transport, server)

        val echo = peer.send(CoapCode.POST, "lock").options.echo!!
        peer.send(CoapCode.POST, "lock") { returning(ByteArray(9) { 7 }) }

        val rejected = fixture.events.filterIsInstance<SecurityRejected>()
        assertEquals(List(2) { SecurityRejected.Reason.REQUEST_NOT_FRESH }, rejected.map { it.reason })
        assertTrue(rejected.all { it.peer == transport.localEndpoint && it.responseCode == CoapCode.UNAUTHORIZED && it.error == null })
        val completed = fixture.events.filterIsInstance<EndpointEvent.RequestCompleted>()
        assertEquals(List(2) { CoapCode.UNAUTHORIZED to "/lock" }, completed.map { it.responseCode to it.resourcePath })
        val asked = records.filter { "fresh request" in it.message }
        assertEquals(listOf("it has no Echo value", "its Echo value is stale"), asked.map { it.message.substringAfter("): ") })
        assertTrue(asked.all { it.level == LogLevel.DEBUG && it.error == null })
        assertTrue(asked.none { "lock" in it.message || echo.toHex() in it.message }, "$asked")
    }
}
