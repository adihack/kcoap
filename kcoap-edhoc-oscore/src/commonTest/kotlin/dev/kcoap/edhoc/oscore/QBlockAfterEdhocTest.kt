package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.EadHandler
import dev.kcoap.edhoc.EadItem
import dev.kcoap.edhoc.EdhocMessage
import dev.kcoap.edhoc.oscore.EdhocStack.Companion.edhocStack
import dev.kcoap.oscore.MutableSecurityContextRepository
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.testkit.InMemoryConnections
import dev.kcoap.testkit.InMemoryLink
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Q-Block bodies (RFC 9177) among the first requests after `runCombined`, with their lease of the peer's NSTART slot
 * (§7.2): message_3 is at the server before a body that is Non-confirmable or has several blocks, so that it neither
 * waits for a request that waits for its slot, nor sends blocks to a server without the context, nor holds others up.
 */
class QBlockAfterEdhocTest {
    private val crypto = InstantCrypto(DefaultCryptoBackend())
    private val body = ByteArray(3000) { (it % 251).toByte() }

    private suspend fun TestScope.stack(
        network: InMemoryNetwork,
        mode: QBlockMode = QBlockMode.ASSUME_SUPPORTED,
        serverTakes: Duration = Duration.ZERO,
        requestTimeout: Duration? = null,
    ): EdhocStack {
        val qBlock = QBlockClientConfig(mode, withMessageSecurity = true)
        return stack(InMemoryLink.Datagrams(network), qBlock, serverTakes, requestTimeout)
    }

    /** A server that needs [serverTakes] to add the context, once it has verified message_3. */
    private suspend fun TestScope.stack(
        link: InMemoryLink,
        qBlock: QBlockClientConfig,
        serverTakes: Duration,
        requestTimeout: Duration? = null,
    ): EdhocStack = edhocStack(crypto, link, qBlock = qBlock, requestTimeout = requestTimeout) { them, contexts ->
        val slow = object : MutableSecurityContextRepository by contexts {
            override suspend fun addIfAbsent(context: SecurityContext): Boolean {
                delay(serverTakes)
                return contexts.addIfAbsent(context)
            }
        }
        EdhocServer(them.responderConfig(), crypto, slow, timeSource = testScheduler.timeSource)
    }

    private fun TestScope.network(seed: Int = 1) = InMemoryNetwork(backgroundScope, Random(seed))

    private class LargeMessage3(private val size: Int) : EadHandler {
        override suspend fun produce(message: EdhocMessage): List<EadItem> =
            if (message == EdhocMessage.MESSAGE_3 && size > 0) listOf(EadItem.padding(ByteArray(size))) else emptyList()
    }

    private suspend fun EdhocStack.putNonConfirmable(payload: ByteArray = body): CoapCode =
        client.put(uri("/firmware"), payload) { nonConfirmable() }.code

    private suspend fun EdhocStack.getNonConfirmable(path: String): CoapResponse =
        client.get(uri(path)) { nonConfirmable() }

    /** The messages of EDHOC itself carry no option that a server with EDHOC and nothing else may refuse (RFC 9177 §4.1). */
    @Test
    fun theMessagesOfEdhocGoWithoutQBlock() = runTest {
        for (mode in listOf(QBlockMode.ASSUME_SUPPORTED, QBlockMode.PROBE)) {
            val stack = stack(network(), mode)
            stack.handshake().run()
            val requests = stack.requests()
            val paths = requests.map { it.options.path }
            assertEquals(List(2) { "/.well-known/edhoc" }, paths, "$mode, no probe before them")
            for (request in requests) {
                assertFalse(CoapOptions.Q_BLOCK1.number in request.options, "$mode: $request")
                assertFalse(CoapOptions.Q_BLOCK2.number in request.options, "$mode: $request")
            }
            stack.close()
        }
    }

    /** The body's slot is all the peer has (RFC 7252 §4.7), and the request with message_3 needs it. */
    @Test
    fun aNonConfirmableBodyAndTheRequestWithMessage3DoNotWaitForEachOther() = runTest {
        for (message3 in listOf(0, 2_400)) {
            for (isUpload in listOf(false, true)) {
                val network = network()
                val stack = stack(network)
                val protection = stack.startCombined(stack.peers.initiatorConfig(eadHandler = LargeMessage3(message3)))
                network.conditions = LinkConditions(latency = 50.milliseconds)

                val confirmable = async { stack.client.get(stack.uri("/lights")).code }
                val nonConfirmable = async {
                    delay(10)
                    if (isUpload) stack.putNonConfirmable() else stack.getNonConfirmable("/lights").code
                }

                withTimeout(5.seconds) {
                    assertEquals(CoapCode.CONTENT, confirmable.await())
                    assertEquals(if (isUpload) CoapCode.CHANGED else CoapCode.CONTENT, nonConfirmable.await())
                }
                assertFalse(protection.isMessage3Pending())
                assertEquals(1, stack.contexts.added)
                stack.close()
            }
        }
    }

    /** RFC 9177 §7.2: the blocks go out in one burst, and all but the first would find no context. */
    @Test
    fun aNonConfirmableUploadAsTheFirstRequestArrivesWhole() = runTest {
        for (mode in listOf(QBlockMode.ASSUME_SUPPORTED, QBlockMode.PROBE)) {
            for (serverTakes in listOf(Duration.ZERO, 5.milliseconds, 3.seconds)) {
                val network = network()
                val stack = stack(network, mode, serverTakes)
                if (mode == QBlockMode.PROBE) {
                    stack.startCombined()
                    stack.client.get(stack.uri("/lights")) // from here on the client knows that the server has Q-Block
                }
                val protection = stack.startCombined()
                network.conditions = LinkConditions(latency = 20.milliseconds)
                val before = stack.requests().size

                assertEquals(CoapCode.CHANGED, stack.putNonConfirmable(), "$mode, the server takes $serverTakes")

                assertContentEquals(body, stack.stored.single())
                val requests = stack.requests().drop(before)
                assertEquals("/.well-known/edhoc", requests.first().options.path, "message_3 goes ahead, once")
                assertTrue(requests.drop(1).all { it.options.oscore != null && !it.options.edhoc })
                assertFalse(protection.isMessage3Pending())
                stack.close()
            }
        }
    }

    /** RFC 7252 §5.2.2: an Empty ACK to the first block says that it arrived, not that the server has the context. */
    @Test
    fun aConfirmableUploadDoesNotOvertakeASlowMessage3() = runTest {
        val network = network()
        val stack = stack(network, serverTakes = 3.seconds)
        stack.startCombined()
        network.conditions = LinkConditions(latency = 20.milliseconds)

        assertEquals(CoapCode.CHANGED, stack.client.put(stack.uri("/firmware"), body).code)

        assertContentEquals(body, stack.stored.single())
        stack.close()
    }

    /** RFC 8323: a connection keeps the blocks in order, but the server does not wait for one before it takes the next. */
    @Test
    fun anUploadOnAConnectionDoesNotOvertakeMessage3() = runTest {
        val qBlock = QBlockClientConfig(
            QBlockMode.ASSUME_SUPPORTED, withMessageSecurity = true, onReliableTransports = true,
        )
        val stack = stack(InMemoryLink.Connections(InMemoryConnections()), qBlock, serverTakes = 1.seconds)
        stack.startCombined()
        val large = ByteArray(20_000) { (it % 251).toByte() } // more than one message of the connection

        assertEquals(CoapCode.CHANGED, stack.client.put(stack.uri("/firmware"), large).code)

        assertContentEquals(large, stack.stored.single())
        assertTrue(stack.requests().count { it.options.oscore != null } > 1)
        stack.close()
    }

    /** RFC 9668 §3.2.1: the others wait for message_3, not for the last block of the body that was first. */
    @Test
    fun anUploadAsTheFirstRequestHoldsNobodyUp() = runTest {
        val network = network()
        val stack = stack(network)
        stack.startCombined()
        network.conditions = LinkConditions(latency = 50.milliseconds)
        val large = ByteArray(20_000) { (it % 251).toByte() }
        val upload = async { stack.client.put(stack.uri("/firmware"), large).code }
        delay(200)

        withTimeout(1.seconds) { assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText()) }

        assertFalse(upload.isCompleted)
        assertEquals(CoapCode.CHANGED, upload.await())
        assertContentEquals(large, stack.stored.single())
        stack.close()
    }

    /** RFC 9668 §3.2: the round trip is saved where the first request is one Confirmable message, also with Q-Block. */
    @Test
    fun aConfirmableRequestOfOneMessageStillCarriesMessage3() = runTest {
        for (payload in listOf(0, 300)) {
            val network = network()
            val stack = stack(network)
            val protection = stack.startCombined()
            network.conditions = LinkConditions(latency = 50.milliseconds)
            val before = stack.requests().size
            val started = testScheduler.timeSource.markNow()

            if (payload == 0) {
                stack.client.get(stack.uri("/lights"))
            } else {
                stack.client.put(stack.uri("/firmware"), ByteArray(payload))
            }

            assertEquals(100.milliseconds, started.elapsedNow())
            val request = stack.requests().drop(before).single()
            assertTrue(request.options.edhoc)
            assertFalse(protection.isMessage3Pending())
            stack.close()
        }
    }

    /** RFC 9177 §4.1: the probe of an unknown server is such a message, so the body after it finds the context there. */
    @Test
    fun theProbeOfAnUnknownServerCarriesMessage3ForTheBodyAfterIt() = runTest {
        val stack = stack(network(), QBlockMode.PROBE)
        val protection = stack.startCombined()

        assertEquals(CoapCode.CHANGED, stack.putNonConfirmable())

        assertContentEquals(body, stack.stored.single())
        assertTrue(stack.continuations().isEmpty())
        assertEquals(1, stack.requests().count { it.options.edhoc })
        assertFalse(protection.isMessage3Pending())
        stack.close()
    }

    /** The probe goes under the old protection then, and message_1 without any, as ever. */
    @Test
    fun aNewHandshakeStartsAlsoWhenItsClientHasToProbeAgain() = runTest {
        val stack = stack(network(), QBlockMode.PROBE)
        stack.startCombined()
        assertEquals(CoapCode.CONTENT, stack.client.get(stack.uri("/lights")).code)

        delay(2.hours) // longer than the client remembers that the server has Q-Block
        stack.startCombined()

        assertEquals(CoapCode.CONTENT, stack.client.get(stack.uri("/lights")).code)
        assertEquals(2, stack.contexts.added)
        stack.close()
    }

    /**
     * Three in ten messages are lost, but never two in a row in one direction, which leaves every transmission its
     * chance: nothing may fail then, whatever is lost.
     */
    @Test
    fun firstBodiesArriveOverALossyNetwork() = runTest {
        for (seed in 1..5) {
            val network = network(seed)
            val stack = stack(network, serverTakes = 100.milliseconds)
            val message3 = LargeMessage3(if (seed % 2 == 0) 0 else 2_400)
            stack.startCombined(stack.peers.initiatorConfig(eadHandler = message3))
            network.conditions = LinkConditions(duplicationRate = 0.1, latency = 20.milliseconds)
            val losses = Random(seed)
            val justLost = mutableSetOf<Endpoint>()
            network.filter = { datagram ->
                val isLost = datagram.from !in justLost && losses.nextInt(10) < 3
                if (isLost) justLost += datagram.from else justLost -= datagram.from
                !isLost
            }

            val outcomes = listOf(
                async { stack.putNonConfirmable() },
                async { stack.client.get(stack.uri("/lights")).code },
                async { stack.client.put(stack.uri("/firmware"), body).code },
                async { stack.getNonConfirmable("/lights").code },
            ).map { it.await() }

            val expected = listOf(CoapCode.CHANGED, CoapCode.CONTENT, CoapCode.CHANGED, CoapCode.CONTENT)
            assertEquals(expected, outcomes, "seed $seed")
            assertEquals(listOf(true, true), stack.stored.map { it.contentEquals(body) }, "seed $seed")
            assertEquals(1, stack.contexts.added)
            stack.close()
        }
    }

    /** message_3 gets no answer: the body fails with the reason before it takes the slot, and the next one completes. */
    @Test
    fun aLostMessage3FailsTheBodyAndTheNextOneBringsItAgain() = runTest {
        val network = network()
        val stack = stack(network, requestTimeout = 5.seconds)
        val protection = stack.startCombined()
        network.conditions = LinkConditions(lossRate = 1.0)
        val started = testScheduler.timeSource.markNow()

        val failures = List(3) { async { runCatching { stack.putNonConfirmable() }.exceptionOrNull() } }
            .map { assertIs<CoapException>(it.await()) }

        assertEquals(5.seconds, started.elapsedNow(), "one timeout for all of them")
        for (failure in failures) {
            assertEquals(CoapException.Reason.SECURITY, failure.reason)
            val cause = generateSequence<Throwable>(failure) { it.cause }.filterIsInstance<CoapException>().last()
            assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, cause.reason)
        }
        assertTrue(protection.isMessage3Pending())
        assertEquals(0, stack.client.endpoint.stats().exchanges)

        network.conditions = LinkConditions.Perfect
        withTimeout(5.seconds) { assertEquals(CoapCode.CHANGED, stack.putNonConfirmable()) }
        assertContentEquals(body, stack.stored.single())
        assertEquals(1, stack.contexts.added)
        stack.close()
    }

    /** The wait for another request ends with that one, and the body then has its whole `requestTimeout`. */
    @Test
    fun aBodyThatWaitsForARequestWithoutAnAnswerGoesOnAfterIt() = runTest {
        val network = network()
        val stack = stack(network, requestTimeout = 5.seconds)
        stack.startCombined()
        network.conditions = LinkConditions(latency = 900.milliseconds)
        val slow = async { runCatching { stack.client.get(stack.uri("/slow")) }.exceptionOrNull() }
        delay(1.seconds)

        assertEquals(CoapCode.CHANGED, stack.putNonConfirmable())

        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, assertIs<CoapException>(slow.await()).reason)
        assertEquals(1, stack.continuations().size, "message_3 on its own, since nobody knows whether it arrived")
        assertEquals(1, stack.contexts.added)
        stack.close()
    }

    /** Cancelled while it waits for another request, or while it brings message_3 itself: nobody else is held for it. */
    @Test
    fun aCancelledBodyLeavesNothingBehind() = runTest {
        for (waits in listOf(true, false)) {
            val network = network()
            val stack = stack(network)
            stack.startCombined()
            network.conditions = LinkConditions(latency = 1.seconds)
            val first = if (waits) launch { stack.client.get(stack.uri("/slow")) } else null
            delay(100)
            val body = launch { stack.putNonConfirmable() }
            delay(1.seconds)
            body.cancelAndJoin()
            first?.cancelAndJoin()
            network.conditions = LinkConditions.Perfect

            withTimeout(1.seconds) { assertEquals(CoapCode.CHANGED, stack.putNonConfirmable()) }

            assertEquals(1, stack.stored.size)
            assertEquals(1, stack.contexts.added)
            stack.close()
        }
    }

    /** The application runs EDHOC again while a body waits for the message_3 of the first session: it needs the second's. */
    @Test
    fun aBodyThatWaitedForAnOlderSessionWaitsForTheNewOneToo() = runTest {
        val stack = stack(network())
        stack.startCombined()
        val slow = async { stack.client.get(stack.uri("/slow")).payloadAsText() }
        while (stack.handled.isEmpty()) delay(10)
        val upload = async { stack.putNonConfirmable() }
        delay(10)
        val second = stack.startCombined()
        assertTrue(stack.stored.isEmpty())

        stack.slowGate.complete(Unit)

        assertEquals("done", slow.await())
        assertEquals(CoapCode.CHANGED, upload.await())
        assertFalse(second.isMessage3Pending(), "the body went under the new context")
        assertEquals(2, stack.contexts.added)
        stack.close()
    }

    /** They were ready under the older session when they began to wait for the slot, one after the other. */
    @Test
    fun bodiesInTheQueueForTheSlotGoAfterTheMessage3OfANewSession() = runTest {
        val network = network()
        val stack = stack(network)
        stack.startCombined()
        stack.client.get(stack.uri("/lights"))
        val (_, protection) = stack.handshake().runCombined()
        network.conditions = LinkConditions(latency = 50.milliseconds)
        val bodies = List(6) { i ->
            async { if (i % 2 == 0) stack.getNonConfirmable("/lights").code else stack.putNonConfirmable() }
        }
        delay(150) // the first one has its answer, the second is under way

        stack.security.install(stack.client, stack.base, protection)

        withTimeout(10.seconds) {
            val outcomes = bodies.map { runCatching { it.await() } }
            assertEquals(CoapCode.CONTENT, outcomes.first().getOrThrow())
            for (queued in outcomes.drop(2)) assertTrue(queued.getOrThrow().isSuccess)
        }
        assertFalse(protection.isMessage3Pending())
        stack.close()
    }

    /**
     * A new session's protection installed while a body is under way: its next requests, for more blocks, go out in the
     * context the body began in, which the server still has, and message_3 does not wait for the end of the body.
     */
    @Test
    fun aBodyUnderWayDoesNotHoldTheMessage3OfANewSession() = runTest {
        val network = network()
        val stack = stack(network)
        stack.startCombined()
        val large = ByteArray(20_000) { (it % 251).toByte() }
        stack.client.put(stack.uri("/firmware"), large)
        val (_, protection) = stack.handshake().runCombined()
        network.conditions = LinkConditions(latency = 500.milliseconds)
        val download = async { stack.getNonConfirmable("/firmware") }
        delay(500)
        stack.security.install(stack.client, stack.base, protection)

        withTimeout(10.seconds) { assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText()) }

        assertContentEquals(large, download.await().payload)
        assertFalse(protection.isMessage3Pending())
        stack.close()
    }
}
