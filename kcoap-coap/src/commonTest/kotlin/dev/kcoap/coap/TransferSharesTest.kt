package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.LimitReached.Limit
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest

/** Who loses a Block1 upload or a cached Block2 representation when `maxConcurrentTransfers` is reached. */
class TransferSharesTest {
    private companion object {
        const val CAPACITY = 8
    }

    private suspend fun StackFixture.transferServer(): CoapServer = server(CoapServerConfig(maxConcurrentTransfers = CAPACITY)) {
        for (path in listOf("r") + List(100) { "r$it" }) {
            resource(path) {
                put { CoapResponse.changed() }
                get { CoapResponse.content(ByteArray(300)) }
            }
        }
    }

    private suspend fun RawClient.block(path: String, number: Long, more: Boolean = true): CoapCode =
        ask(CoapCode.PUT, path, ByteArray(64)) { block1(BlockOption(number, more, 2)) }.code

    private suspend fun RawClient.part(path: String, number: Long): CoapMessage =
        ask(CoapCode.GET, path) { block2(BlockOption(number, false, 2)) }

    private fun StackFixture.evicted(): List<Endpoint> =
        events.filterIsInstance<EndpointEvent.LimitReached>().filter { it.limit == Limit.BLOCKWISE_TRANSFERS }.map { it.peer }

    @Test
    fun aPeerThatOpensManyUploadsPushesOutItsOwn() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.transferServer()
        val victim = RawClient.of(fixture, server)
        val hog = RawClient.of(fixture, server)
        assertEquals(CoapCode.CONTINUE, victim.block("r", 0))
        repeat(3 * CAPACITY) { assertEquals(CoapCode.CONTINUE, hog.block("r$it", 0)) }

        assertEquals(CoapCode.CONTINUE, victim.block("r", 1))
        assertEquals(CoapCode.CHANGED, victim.block("r", 2, more = false))
        assertEquals(2 * CAPACITY + 1, fixture.evicted().size, "every eviction is reported")
        assertEquals(setOf(hog.endpoint), fixture.evicted().toSet(), "with the peer that lost the transfer")
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, hog.block("r0", 1), "its oldest went first")
        assertEquals(CoapCode.CONTINUE, hog.block("r${3 * CAPACITY - 1}", 1))
    }

    @Test
    fun manyPeersThatOnlyStartUploadsPushOutNoneUnderWay() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.transferServer()
        val victim = RawClient.of(fixture, server)
        // More than a share, all of them past their first block.
        for (path in listOf("r", "r1", "r2")) {
            assertEquals(CoapCode.CONTINUE, victim.block(path, 0))
            assertEquals(CoapCode.CONTINUE, victim.block(path, 1))
        }
        val spoofed = List(3 * CAPACITY) { RawClient.of(fixture, server) }
        spoofed.forEach { assertEquals(CoapCode.CONTINUE, it.block("r", 0)) }

        for (path in listOf("r", "r1", "r2")) assertEquals(CoapCode.CHANGED, victim.block(path, 2, more = false), path)
        assertTrue(victim.endpoint !in fixture.evicted())
    }

    @Test
    fun aPeerKeepsAShareWhenAnotherFillsTheRest() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.transferServer()
        val hog = RawClient.of(fixture, server)
        repeat(CAPACITY) {
            assertEquals(CoapCode.CONTINUE, hog.block("r$it", 0))
            assertEquals(CoapCode.CONTINUE, hog.block("r$it", 1))
        }
        val others = List(3) { RawClient.of(fixture, server) }
        others.forEach { assertEquals(CoapCode.CONTINUE, it.block("r", 0)) }
        others.forEach { assertEquals(CoapCode.CHANGED, it.block("r", 1, more = false)) }
        assertTrue(fixture.evicted().isNotEmpty() && fixture.evicted().all { it == hog.endpoint }, "${fixture.evicted()}")
    }

    @Test
    fun rfc7959Section2_4ARepresentationBeingReadIsKeptFromOtherPeers() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.transferServer()
        val reader = RawClient.of(fixture, server)
        assertEquals(BlockOption(1, true, 2), run { reader.part("r", 0); reader.part("r", 1) }.options.block2)
        val hog = RawClient.of(fixture, server)
        repeat(3 * CAPACITY) { hog.part("r$it", 0) }
        assertEquals(setOf(hog.endpoint), fixture.evicted().toSet())
        val runs = fixture.events.count { it is EndpointEvent.LimitReached }
        assertEquals(CoapCode.CONTENT, reader.part("r", 2).code)
        assertEquals(runs, fixture.events.count { it is EndpointEvent.LimitReached }, "served from the cache, not made again")
    }

    @Test
    fun aRepresentationReadToItsEndMakesRoomBeforeOneJustStarted() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.transferServer()
        val reader = RawClient.of(fixture, server)
        repeat(CAPACITY - 1) { path ->
            var number = 0L
            while (reader.part("r$path", number).options.block2?.more == true) number++
        }
        reader.part("r50", 0)
        RawClient.of(fixture, server).part("r", 0)
        assertEquals(listOf(reader.endpoint), fixture.evicted(), "the client with the most made room")

        reader.part("r50", 1)
        assertEquals(1, fixture.evicted().size, "the transfer just started is still there")
    }

    /**
     * RFC 7252 §5.1: what a GET or FETCH brought can be asked for again, and the answer to a PUT only by uploading again.
     * So a client whose share is full of both loses the former.
     */
    @Test
    fun anAnswerToAnUploadOutlivesWhatItsClientCanAskForAgain() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.largeAnswerServer()
        val client = RawClient.of(fixture, server)
        assertEquals(CoapCode.CHANGED, client.answer("r0", 0))
        repeat(3 * CAPACITY) { client.part("r$it", 0) }
        assertEquals(CoapCode.CHANGED, client.answer("r0", 1))

        // With nothing else left, its oldest answer goes, and one it has all of before that.
        repeat(CAPACITY) { client.answer("r${it + 1}", 0) }
        assertEquals(CoapCode.CHANGED, client.answer("r0", 1), "under way")
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, client.answer("r1", 1))
        for (number in 1L..4L) client.answer("r$CAPACITY", number)
        client.answer("r20", 0)
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, client.answer("r$CAPACITY", 1), "read to its end")
        assertEquals(CoapCode.CHANGED, client.answer("r2", 1))
    }

    /** As above, when all the rest is under way: then what the client can ask for again is not kept at all. */
    @Test
    fun anAnswerToAnUploadDoesNotGiveWayToWhatItsClientCanAskForAgain() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.largeAnswerServer()
        val client = RawClient.of(fixture, server)
        repeat(CAPACITY - 1) { path -> for (number in 0L..1L) client.part("r$path", number) }
        assertEquals(CoapCode.CHANGED, client.answer("r10", 0))

        assertEquals(CoapCode.CONTENT, client.part("r20", 0).code)
        assertEquals(listOf(client.endpoint), fixture.evicted(), "it is reported like one that was dropped")
        assertEquals(CoapCode.CONTENT, client.part("r20", 1).code, "the handler runs again")
        assertEquals(CoapCode.CHANGED, client.answer("r10", 1))
        assertEquals(CAPACITY, server.stats().block2Transfers)
    }

    /** GET and PUT of `r0`, `r1` and so on are answered with five blocks of 64 bytes. */
    private suspend fun StackFixture.largeAnswerServer(): CoapServer =
        server(CoapServerConfig(maxConcurrentTransfers = CAPACITY)) {
            for (path in List(3 * CAPACITY) { "r$it" }) {
                resource(path) {
                    get { CoapResponse.content(ByteArray(300)) }
                    put { CoapResponse(CoapCode.CHANGED, payload = ByteArray(300)) }
                }
            }
        }

    /** Uploads to [path] when [number] is 0, and else asks for that block of the answer. */
    private suspend fun RawClient.answer(path: String, number: Long): CoapCode =
        ask(CoapCode.PUT, path) { block2(BlockOption(number, false, 2)) }.code

    /**
     * With the default limits, on a server that others keep busy: every upload makes it send more large notifications to
     * the same client than that has a share for.
     */
    @Test
    fun aClientThatObservesALargeResourceOftenGetsTheAnswerToItsUpload() = runTest {
        val fixture = StackFixture(this)
        var state = 0
        lateinit var observed: ObservableResource
        val server = fixture.server {
            resource("other") { get { CoapResponse.content(ByteArray(3000)) } }
            observed = resource("large") {
                observable()
                get { CoapResponse.content(ByteArray(3000) { state.toByte() }) }
                put {
                    state++
                    observed.notifyObservers()
                    CoapResponse(CoapCode.CHANGED, payload = ByteArray(3000) { state.toByte() })
                }
            }
        }
        val client = fixture.client()
        val observations = 20
        val latest = IntArray(observations)
        repeat(observations) { index ->
            backgroundScope.launch {
                val notifications = client.observe(fixture.uri(server, "/large?n=$index"))
                notifications.collect { latest[index] = it.payload.last().toInt() }
            }
        }
        delay(10.seconds)
        assertEquals(observations, server.stats().observers)
        val capacity = server.config.maxConcurrentTransfers
        repeat(capacity - observations) { RawClient.of(fixture, server).part("other", 0) }
        assertEquals(capacity, server.stats().block2Transfers, "as many as there is room for")

        for (upload in 1..3) {
            val answer = client.put(fixture.uri(server, "/large"), ByteArray(10))
            assertEquals(CoapCode.CHANGED, answer.code)
            assertContentEquals(ByteArray(3000) { upload.toByte() }, answer.payload)
            delay(10.seconds)
            assertEquals(List(observations) { upload }, latest.toList(), "what was given up is asked for again")
        }
    }

    /** RFC 7959 §2.4, §2.5: the transfers of verified clients and those of the others, when nobody asks any more. */
    @Test
    fun bothKindsOfTransfersExpireOnAServerWithMessageSecurity() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(CoapServerConfig(security = ServerSide())) {
            resource("open") {
                access = AccessPolicy.Public
                get { CoapResponse.content(ByteArray(5000)) }
            }
            resource("r") { get { CoapResponse.content(ByteArray(5000)) } }
        }
        fixture.client().get(fixture.uri(server, "/open"))
        delay(10.seconds)
        fixture.client(CoapClientConfig { security = ClientSide() }).get(fixture.uri(server, "/r"))
        assertEquals(2, server.stats().block2Transfers)

        delay(server.endpoint.parameters.exchangeLifetime - 5.seconds)
        assertEquals(1, server.stats().block2Transfers, "the first one is over")
        delay(10.seconds)
        assertEquals(0, server.stats().block2Transfers)
    }

    /**
     * ADR 0022: "a flood without a key ends other fragmented messages at most, never the upload of a client that was
     * verified". Every server with EDHOC has a resource that is open to all, and two blocks of 16 bytes make a transfer
     * under way, whose sender need not see the answers.
     */
    @Test
    fun adr0022AFloodWithoutAKeyEndsNoTransferOfAVerifiedClient() = runTest {
        val fixture = StackFixture(this)
        fixture.network.conditions = LinkConditions(latency = 20.milliseconds)
        val config = CoapServerConfig(security = ServerSide(), maxConcurrentTransfers = CAPACITY)
        var stored = 0
        val server = fixture.server(config) {
            resource("open") {
                access = AccessPolicy.Public
                post { CoapResponse.changed() }
            }
            resource("r") {
                put {
                    stored = payload.size
                    CoapResponse.changed()
                }
            }
        }
        val client = fixture.client(CoapClientConfig { security = ClientSide() })

        val upload = async { client.put(fixture.uri(server, "/r"), ByteArray(5000)) }
        delay(100.milliseconds)
        repeat(CAPACITY + 1) { index ->
            for (number in 0L..1L) {
                val block = CoapMessage.request(CoapCode.POST) {
                    type = CoapMessageType.NON
                    messageId = number.toInt()
                    options {
                        uriPath("open")
                        block1(BlockOption(number, true, 0))
                    }
                    payload = ByteArray(16)
                }
                val source = Endpoint.Udp("10.0.0.$index", 40_000)
                fixture.network.spoof(source, fixture.address(server.endpoint), UdpMessageCodec.encode(block))
            }
        }

        assertEquals(CoapCode.CHANGED, upload.await().code)
        assertEquals(5000, stored)
        assertEquals(CAPACITY, server.stats().block1Transfers, "the flood is bounded")
        assertEquals(listOf("10.0.0.0"), fixture.evicted().map { (it as Endpoint.Udp).host })
    }

    @Test
    fun aBodyOfOneBlockTakesNobodysPlace() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.transferServer()
        val starters = List(CAPACITY) { RawClient.of(fixture, server) }
        starters.forEach { assertEquals(CoapCode.CONTINUE, it.block("r", 0)) }

        val single = RawClient.of(fixture, server)
        repeat(CAPACITY) { assertEquals(CoapCode.CHANGED, single.block("r", 0, more = false)) }
        assertEquals(emptyList(), fixture.evicted())
        starters.forEach { assertEquals(CoapCode.CHANGED, it.block("r", 1, more = false)) }

        assertEquals(CoapCode.CONTINUE, single.block("r1", 0))
        assertEquals(CoapCode.CHANGED, single.block("r1", 0, more = false), "it replaces an upload of its own")
        assertEquals(CoapCode.REQUEST_ENTITY_INCOMPLETE, single.block("r1", 1, more = false))
    }
}
