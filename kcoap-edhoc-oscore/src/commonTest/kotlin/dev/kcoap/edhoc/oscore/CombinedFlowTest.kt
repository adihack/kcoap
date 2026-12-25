package dev.kcoap.edhoc.oscore

import dev.kcoap.cbor.CborReader
import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.codec.ReliableMessageCodec
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.ConnectionIdentifier
import dev.kcoap.edhoc.CredentialResolver
import dev.kcoap.edhoc.EadHandler
import dev.kcoap.edhoc.EadItem
import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocInitiator
import dev.kcoap.edhoc.EdhocMessage
import dev.kcoap.edhoc.EdhocPeerErrorException
import dev.kcoap.edhoc.oscore.EdhocStack.Companion.edhocStack
import dev.kcoap.log.LoggerFactory
import dev.kcoap.oscore.EphemeralSequenceNumberStore
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.OscoreOptionValue
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.oscore.SequenceNumberStore
import dev.kcoap.testkit.InMemoryLink
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * The EDHOC + OSCORE request always completes the handshake (RFC 9668 §3.2): message_3 reaches the server whatever
 * happens to the first request, alone when it does not fit, and the server processes it once.
 */
class CombinedFlowTest {
    private val crypto = InstantCrypto(DefaultCryptoBackend())

    /** Pads message_3, as a certificate chain or a post-quantum signature would. */
    private class LargeMessage3(private val size: Int) : EadHandler {
        override suspend fun produce(message: EdhocMessage): List<EadItem> =
            if (message == EdhocMessage.MESSAGE_3) listOf(EadItem.padding(ByteArray(size))) else emptyList()
    }

    // ---------------------------------------------------------------- through the client and the server

    /** RFC 9668 §3.2.2 step 3.1: a 1024-byte Block1 and a message_3 of 90 bytes exceed one datagram. */
    @Test
    fun aFirstBlockThatDoesNotFitWithMessage3LetsItGoAloneFirst() = runTest {
        val stack = edhocStack(crypto, peers = Peers.withThumbprints(crypto))
        val protection = stack.startCombined()
        val body = ByteArray(3000) { (it % 251).toByte() }

        assertEquals(CoapCode.CHANGED, stack.client.put(stack.uri("/firmware?slot=1"), body).code)

        assertContentEquals(body, stack.stored.single())
        assertEquals(1, stack.continuations().size, "message_3 went to the EDHOC resource")
        assertTrue(stack.sent.none { it.options.edhoc }, "and with no request")
        assertFalse(protection.isMessage3Pending())
        assertEquals(1, stack.contexts.added)
        stack.close()
    }

    /** A message_3 that never fits, as with ML-DSA signatures, over a network that loses and repeats messages. */
    @Test
    fun aMessage3LargerThanADatagramCompletesOverALossyNetwork() = runTest {
        val network = InMemoryNetwork(backgroundScope, Random(3))
        network.conditions = LinkConditions(lossRate = 0.15, duplicationRate = 0.1, latency = 20.milliseconds)
        val stack = edhocStack(crypto, InMemoryLink.Datagrams(network))
        stack.startCombined(stack.peers.initiatorConfig(eadHandler = LargeMessage3(2_400)))

        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())

        assertTrue(stack.sent.none { it.options.edhoc })
        assertTrue(stack.sent.any { (it.options.block1?.number ?: 0L) > 1L }, "message_3 went block-wise")
        assertEquals(1, stack.contexts.added)
        stack.close()
    }

    /**
     * The client's security sends every request to the server through the installed protection, the EDHOC resource's
     * included, as `PeerSecurity(allowUnprotected = true)` does for a resource it has no path of: message_3 on its
     * way alone does not wait for itself.
     */
    @Test
    fun message3GoesAloneAlsoThroughAClientThatProtectsTheEdhocResource() = runTest {
        val stack = edhocStack(crypto, peers = Peers.withThumbprints(crypto), edhocName = "kex", allowUnprotected = true)
        val (_, protection) = stack.handshake(path = ".well-known/kex").runCombined()
        stack.security.install(stack.client, stack.base, protection)

        withTimeout(10.seconds) { stack.client.put(stack.uri("/firmware?slot=1"), ByteArray(3000)) }

        val alone = stack.requests().filter { it.options.path == "/.well-known/kex" }
        assertEquals(2, alone.size, "message_1 and message_3")
        assertFalse(protection.isMessage3Pending())
        assertEquals(3000, stack.stored.single().size)
        assertEquals(1, stack.contexts.added)
        stack.close()
    }

    /** A Confirmable Q-Block body (RFC 9177 §7.1) holds no slot that message_3 needs, so it falls back as any request. */
    @Test
    fun aConfirmableQBlockBodyThatDoesNotFitWithMessage3LetsItGoAloneFirst() = runTest {
        val qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, withMessageSecurity = true)
        val stack = edhocStack(crypto, peers = Peers.withThumbprints(crypto), qBlock = qBlock)
        val protection = stack.startCombined()
        val body = ByteArray(3000) { (it % 251).toByte() }

        assertEquals(CoapCode.CHANGED, stack.client.put(stack.uri("/firmware"), body).code)

        assertContentEquals(body, stack.stored.single())
        assertEquals(1, stack.continuations().size, "message_3 went to the EDHOC resource")
        assertFalse(protection.isMessage3Pending())
        stack.close()
    }

    /**
     * Before its first request, a client in `QBlockMode.PROBE` asks whether the server supports Q-Block, and message_3
     * on its own way asks too. That probe waits for nothing that may wait for it: when message_3 does not fit it, and
     * when it is lost.
     */
    @Test
    fun aQBlockProbeAndMessage3DoNotWaitForEachOther() = runTest {
        val qBlock = QBlockClientConfig(QBlockMode.PROBE, withMessageSecurity = true)
        for ((size, isLost) in listOf(2_400 to false, 0 to true)) {
            val network = InMemoryNetwork(backgroundScope, Random(1))
            val stack = edhocStack(crypto, InMemoryLink.Datagrams(network), qBlock = qBlock)
            val protection = stack.startCombined(stack.peers.initiatorConfig(eadHandler = LargeMessage3(size)))
            if (isLost) {
                network.conditions = LinkConditions(lossRate = 1.0)
                launch { withTimeoutOrNull(20.seconds) { stack.client.get(stack.uri("/lights")) } }
                delay(20.seconds)
                network.conditions = LinkConditions.Perfect
            }

            withTimeout(10.seconds) { assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText()) }

            assertFalse(protection.isMessage3Pending())
            assertEquals(1, stack.contexts.added)
            stack.close()
        }
    }

    /** The caller gives up while the server is still busy with the first request; the next request works. */
    @Test
    fun aCancelledFirstRequestDoesNotCostTheHandshake() = runTest {
        val stack = edhocStack(crypto)
        val protection = stack.startCombined()
        val first = launch { stack.client.get(stack.uri("/slow")) }
        while (stack.handled.isEmpty()) delay(10)
        first.cancelAndJoin()
        assertTrue(protection.isMessage3Pending(), "no response verified yet")

        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())

        assertFalse(protection.isMessage3Pending())
        assertEquals(1, stack.sent.filter { it.options.edhoc }.distinctBy { it.messageId }.size, "one combined request")
        assertEquals(1, stack.continuations().size, "then message_3 alone, which the server had")
        assertEquals(listOf("slow", "lights"), stack.handled)
        assertEquals(1, stack.contexts.added)
        stack.close()
    }

    /** Nothing of the first request arrives: the client cannot know, and brings message_3 again. */
    @Test
    fun aFirstRequestThatIsLostDoesNotCostTheHandshake() = runTest {
        val network = InMemoryNetwork(backgroundScope, Random(1))
        val stack = edhocStack(crypto, InMemoryLink.Datagrams(network))
        stack.startCombined()
        network.conditions = LinkConditions(lossRate = 1.0)
        val lost = assertFailsWith<CoapException> { stack.client.get(stack.uri("/lights")) }
        assertEquals(CoapException.Reason.TRANSMISSION_TIMEOUT, lost.reason)
        network.conditions = LinkConditions.Perfect

        // Within the 93 s the server waits for message_3: a fresh message_3 completes the session.
        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())
        assertEquals(1, stack.contexts.added)
        stack.close()
    }

    /**
     * RFC 9528 §3.4: the transport of EDHOC handles message loss. A Non-confirmable request is sent once, and its loss
     * shows only at its timeout, when the server has dropped the session; so message_3 goes ahead of it, Confirmable.
     */
    @Test
    fun aNonConfirmableFirstRequestDoesNotRiskMessage3() = runTest {
        val network = InMemoryNetwork(backgroundScope, Random(1))
        val stack = edhocStack(crypto, InMemoryLink.Datagrams(network))
        val protection = stack.startCombined()
        network.conditions = LinkConditions(lossRate = 1.0)
        val first = async { stack.client.get(stack.uri("/lights")) { nonConfirmable() } }
        val second = async { stack.client.get(stack.uri("/lights")) }
        delay(5.seconds)
        network.conditions = LinkConditions.Perfect

        assertEquals("on", first.await().payloadAsText())
        assertEquals("on", second.await().payloadAsText())
        assertTrue(stack.sent.none { it.options.edhoc })
        assertEquals(1, stack.continuations().size)
        assertFalse(protection.isMessage3Pending())
        stack.close()
    }

    /** RFC 9668 §3.2.1: no simultaneous combined requests; the second one waits for the answer to the first. */
    @Test
    fun aSecondRequestWaitsForTheAnswerToTheCombinedOne() = runTest {
        val stack = edhocStack(crypto)
        stack.startCombined()
        val first = async { stack.client.get(stack.uri("/slow")) }
        val others = List(3) { async { stack.client.get(stack.uri("/lights")) } }
        delay(1.seconds)
        assertEquals(listOf("slow"), stack.handled, "the others are held back")
        assertEquals(1, stack.requests().count { it.options.oscore != null })

        stack.slowGate.complete(Unit)

        assertEquals("done", first.await().payloadAsText())
        assertEquals(List(3) { "on" }, others.map { it.await().payloadAsText() })
        val protected = stack.requests().filter { it.options.oscore != null }
        assertEquals(listOf(true, false, false, false), protected.map { it.options.edhoc }, "only the first one carries message_3")
        assertTrue(stack.continuations().isEmpty())
        stack.close()
    }

    /** Requests that wait survive the cancellation of the one they wait for, and their own costs the others nothing. */
    @Test
    fun waitingRequestsGoOnWhenTheFirstIsCancelled() = runTest {
        val stack = edhocStack(crypto)
        stack.startCombined()
        val first = launch { stack.client.get(stack.uri("/slow")) }
        while (stack.handled.isEmpty()) delay(10)
        val impatient = launch { stack.client.get(stack.uri("/lights")) }
        val patient = List(3) { async { stack.client.get(stack.uri("/lights")) } }
        delay(100)
        impatient.cancelAndJoin()
        first.cancelAndJoin()

        assertEquals(List(3) { "on" }, patient.map { it.await().payloadAsText() })
        assertEquals(1, stack.continuations().size, "one of them brings message_3, the others wait for that")
        assertEquals(listOf("slow", "lights", "lights", "lights"), stack.handled)
        stack.close()
    }

    /** The server rejects message_3: the requests that waited for it fail with its EDHOC error, not one by one. */
    @Test
    fun aRejectedMessage3FailsTheRequestsThatWaitedForIt() = runTest {
        val nobody = CredentialResolver { emptyList() }
        val stack = edhocStack(crypto) { them, contexts ->
            EdhocServer(them.responderConfig(credentialResolver = nobody), crypto, contexts, timeSource = testScheduler.timeSource)
        }
        stack.startCombined(stack.peers.initiatorConfig(eadHandler = LargeMessage3(1_200)))
        val failures = List(2) { async { runCatching { stack.client.get(stack.uri("/lights")) }.exceptionOrNull() } }.map { it.await() }

        for (failure in failures) {
            assertEquals(CoapException.Reason.SECURITY, assertIs<CoapException>(failure).reason)
            val error = generateSequence<Throwable>(failure) { it.cause }.filterIsInstance<EdhocPeerErrorException>().first().error
            assertEquals(EdhocError.UNKNOWN_CREDENTIAL_REFERENCED, error.code)
        }
        assertEquals(1, stack.continuations().size)
        assertTrue(stack.handled.isEmpty())
        stack.close()
    }

    /** An EDHOC resource that answers with something else fails the request, and message_3 stays for the next. */
    @Test
    fun anAnswerThatIsNotEdhocKeepsMessage3() = runTest {
        val answers = ArrayDeque(listOf(CoapResponse.error(CoapCode.SERVICE_UNAVAILABLE), CoapResponse.changed()))
        val security = combined(sendAlone = { answers.removeFirst() })
        val failure = assertFailsWith<EdhocTransferException> { security.protectRequest(request(), peer, 100) }
        assertEquals("Unexpected 5.03 Service Unavailable after message_3", failure.message)
        assertTrue(security.isMessage3Pending())

        assertFalse(security.protectRequest(request(), peer, 1152)!!.message.options.edhoc, "alone again, although it fits")
        assertFalse(security.isMessage3Pending())
    }

    /** The requests that wait for message_3 take every place their client allows, but not the one message_3 needs. */
    @Test
    fun message3FindsAPlaceHoweverManyRequestsWaitForIt() = runTest {
        val perPeer = listOf(1, 5).map { n -> n to edhocStack(crypto, clientLimits = { maxExchangesPerPeer = n }) }
        val inTotal = listOf(1, 5).map { n -> n to edhocStack(crypto, clientLimits = { maxExchanges = n }) }
        val qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, withMessageSecurity = true)
        val inQBlocks = listOf(1, 5).map { n ->
            n to edhocStack(crypto, qBlock = qBlock, clientLimits = { maxExchangesPerPeer = n })
        }
        for ((n, stack) in perPeer + inTotal + inQBlocks) {
            val protection = stack.startCombined(stack.peers.initiatorConfig(eadHandler = LargeMessage3(2_400)))
            val answers = List(n) { async { stack.client.get(stack.uri("/lights")).payloadAsText() } }
            assertEquals(List(n) { "on" }, answers.map { it.await() })
            assertEquals(1, stack.continuations().size)
            assertFalse(protection.isMessage3Pending())
            stack.close()
        }
    }

    // ---------------------------------------------------------------- with a short request timeout

    /** Each block of message_3 has the request timeout, not all of them together with the request they go ahead of. */
    @Test
    fun aMessage3OfSeveralBlocksCompletesOverASlowLinkWithAShortTimeout() = runTest {
        val network = InMemoryNetwork(backgroundScope, Random(1))
        val stack = edhocStack(crypto, InMemoryLink.Datagrams(network), requestTimeout = 5.seconds)
        val protection = stack.startCombined(stack.peers.initiatorConfig(eadHandler = LargeMessage3(2_400)))
        network.conditions = LinkConditions(latency = 900.milliseconds)

        val answers = List(2) { async { stack.client.get(stack.uri("/lights")).payloadAsText() } }.map { it.await() }

        assertEquals(List(2) { "on" }, answers)
        assertEquals(1, stack.continuations().size, "message_3 was sent once, for both of them")
        assertTrue(stack.sent.any { it.options.block1?.number == 2L }, "in three blocks")
        assertFalse(protection.isMessage3Pending())
        assertEquals(1, stack.contexts.added)
        stack.close()
    }

    /** [EdhocClientHandshake] takes any function that carries its messages, with time limits of its own. */
    @Test
    fun aCarrierOfItsOwnMayTakeLongerThanTheTimeout() = runTest {
        val stack = edhocStack(crypto, requestTimeout = 5.seconds)
        val config = stack.peers.initiatorConfig(eadHandler = LargeMessage3(2_400))
        val (_, protection) = EdhocClientHandshake(config, crypto, stack.base) {
            delay(20.seconds)
            stack.edhoc.handle(it.payload, peer, null)
        }.runCombined()
        stack.security.install(stack.client, stack.base, protection)

        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())
        assertFalse(protection.isMessage3Pending())
        stack.close()
    }

    /** The requests beside a first one that takes too long have their whole time once it has ended. */
    @Test
    fun aFirstRequestWithoutAnAnswerInTimeLetsTheOthersGoOn() = runTest {
        val stack = edhocStack(crypto, requestTimeout = 5.seconds)
        val protection = stack.startCombined()
        val first = async { runCatching { stack.client.get(stack.uri("/slow")) } }
        val others = List(3) { async { stack.client.get(stack.uri("/lights")).payloadAsText() } }

        val failure = assertIs<CoapException>(first.await().exceptionOrNull())
        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, failure.reason)
        assertEquals(List(3) { "on" }, others.map { it.await() })
        assertFalse(protection.isMessage3Pending())
        assertEquals(1, stack.contexts.added)
        stack.close()
    }

    /** A server that says nothing: the first request runs out of time, and those that waited share what followed. */
    @Test
    fun aSilentServerEndsEveryRequestWithItsReason() = runTest {
        val network = InMemoryNetwork(backgroundScope, Random(1))
        val stack = edhocStack(crypto, InMemoryLink.Datagrams(network), requestTimeout = 5.seconds)
        val protection = stack.startCombined()
        network.conditions = LinkConditions(lossRate = 1.0)
        val started = testScheduler.timeSource.markNow()

        val failures = List(4) { async { runCatching { stack.client.get(stack.uri("/lights")) }.exceptionOrNull() } }
            .map { assertIs<CoapException>(it.await()) }

        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, failures.first().reason)
        for (failure in failures.drop(1)) {
            assertEquals(CoapException.Reason.SECURITY, failure.reason)
            val causes = generateSequence<Throwable>(failure) { it.cause }.filterIsInstance<CoapException>()
            assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, causes.last().reason)
        }
        assertEquals(10.seconds, started.elapsedNow(), "one timeout for the request, one for message_3 on its own")
        assertTrue(protection.isMessage3Pending(), "the next request tries again")
        assertEquals(0, stack.client.endpoint.stats().exchanges)
        stack.close()
    }

    /** What has no limit of its own stays within the timeout, also for a request that waited for another one. */
    @Test
    fun aSequenceNumberStoreThatHangsEndsTheRequestInTime() = runTest {
        var isHanging = false
        val store = object : SequenceNumberStore {
            private val delegate = EphemeralSequenceNumberStore()
            override suspend fun load(contextName: String): Long? = delegate.load(contextName)
            override suspend fun store(contextName: String, limit: Long) {
                if (isHanging) awaitCancellation()
                delegate.store(contextName, limit)
            }
        }
        val stack = edhocStack(crypto, requestTimeout = 5.seconds)
        val (_, protection) = EdhocClientHandshake
            .over(stack.client, stack.base, stack.peers.initiatorConfig(), crypto, sequenceStore = store).runCombined()
        stack.security.install(stack.client, stack.base, protection)
        isHanging = true
        val started = testScheduler.timeSource.markNow()

        val failures = List(2) { async { runCatching { stack.client.get(stack.uri("/lights")) }.exceptionOrNull() } }
            .map { assertIs<CoapException>(it.await()).reason }

        assertEquals(List(2) { CoapException.Reason.RESPONSE_TIMEOUT }, failures)
        assertEquals(10.seconds, started.elapsedNow())
        isHanging = false
        assertEquals("on", stack.client.get(stack.uri("/lights")).payloadAsText())
        assertFalse(protection.isMessage3Pending())
        stack.close()
    }

    // ---------------------------------------------------------------- the layer on its own

    private val peer = Endpoint.Udp("192.0.2.7", 5683)
    private val message3 = byteArrayOf(0x58, 90) + ByteArray(90) { 7 }

    private fun request(payload: Int = 0, options: OptionSet.Builder.() -> Unit = {}) = CoapMessage.request(CoapCode.GET) {
        messageId = 1
        token = byteArrayOf(0x42, 0x43)
        options { uriPath("x"); options() }
        this.payload = ByteArray(payload)
    }

    /** Marks a request instead of protecting it, and takes any response with an OSCORE option for verified. */
    private object Toy : ClientMessageSecurity {
        override suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean) = true

        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest = object : ProtectedRequest {
            override val message = request.toBuilder().options { oscore(byteArrayOf(0x09, 0x01, 0x05)) }.build()

            override suspend fun unprotectResponse(response: CoapMessage): ResponseVerification =
                if (response.options.oscore != null) ResponseVerification.Verified(response) else ResponseVerification.Unverified(response, "toy")

            override suspend fun protectInSameContext(request: CoapMessage, maxMessageSize: Int) = null

            override suspend fun onExchangeEnded() {}
        }
    }

    private fun combined(sendAlone: (suspend (ByteArray) -> CoapResponse)?): CombinedRequestSecurity =
        CombinedRequestSecurity(Toy, message3, LoggerFactory.Global, edhocPath = "/.well-known/edhoc", sendAlone)

    private fun verified(request: ProtectedRequest) = CoapMessage.response(request.message, CoapCode.CONTENT) { options { oscore(ByteArray(0)) } }

    private fun edhocError(request: ProtectedRequest, error: EdhocError) =
        EdhocOverCoap.errorResponse(error.encode()).toMessage(request.message.token)

    /** RFC 9668 §3.2.2 step 3.1, to the byte, in the framing of each link: header, token and options count. */
    @Test
    fun rfc9668Section3_2_2TheSizeBoundaryIsExact() = runTest {
        val framings = mapOf(
            peer to UdpMessageCodec,
            Endpoint.Tcp("192.0.2.7", 5683) to ReliableMessageCodec.Tcp,
            Endpoint.WebSocket("ws://192.0.2.7/.well-known/coap") to ReliableMessageCodec.WebSocket,
        )
        for ((address, codec) in framings) {
            val expected = Toy.protectRequest(request(1000), address, maxMessageSize = 1152).message.toBuilder().apply {
                payload = message3 + payload
                options { edhoc() }
            }.build()
            val size = codec.encode(expected).size
            val alone = mutableListOf<ByteArray>()
            fun security() = combined { alone += it; CoapResponse.changed() }

            val fits = security().protectRequest(request(1000), address, size)!!.message
            assertContentEquals(codec.encode(expected), codec.encode(fits), "$address: $size bytes fit")
            assertTrue(alone.isEmpty())

            val tooLarge = security().protectRequest(request(1000), address, size - 1)!!.message
            assertFalse(tooLarge.options.edhoc, "$address: one byte too large")
            assertEquals(1000, tooLarge.payloadSize)
            assertContentEquals(message3, alone.single())
        }
    }

    /** Without a way to send it alone, message_3 travels again, and the request that cannot take it says why. */
    @Test
    fun withoutTheSequentialFlowMessage3IsAttachedAgainUntilAResponseVerifies() = runTest {
        val security = CombinedRequestSecurity(Toy, message3)
        val tooLarge = assertFailsWith<MessageSecurityException> { security.protectRequest(request(1100), peer) }
        assertTrue("1152 bytes" in tooLarge.message.orEmpty(), tooLarge.message)

        val first = security.protectRequest(request(), peer)!!
        assertTrue(first.message.options.edhoc)
        first.onExchangeEnded()
        val second = security.protectRequest(request(), peer)!!
        assertTrue(second.message.options.edhoc, "no response verified")
        assertIs<ResponseVerification.Verified>(second.unprotectResponse(verified(second)))
        second.onExchangeEnded()

        assertFalse(security.isMessage3Pending())
        assertFalse(security.protectRequest(request(), peer)!!.message.options.edhoc)
    }

    /**
     * A server other than kcoap's answers a repeated combined request with an EDHOC error, since its session is
     * complete: message_3 is dropped. The first answer of that kind is about message_3 itself, and a code other than 1
     * is no lost session, so both leave it.
     */
    @Test
    fun aRepeatedRequestAnsweredWithNoSessionDropsMessage3() = runTest {
        val noSession = EdhocError.unspecified("No session")
        val security = CombinedRequestSecurity(Toy, message3)
        val answers = listOf(
            noSession to true,
            EdhocError.unknownCredentialReferenced() to true,
            noSession to false,
        )
        for ((error, staysPending) in answers) {
            val request = security.protectRequest(request(), peer)!!
            assertTrue(request.message.options.edhoc)
            val unverified = request.unprotectResponse(edhocError(request, error))
            assertIs<ResponseVerification.Unverified>(unverified, "the stack repeats nothing")
            assertTrue("EDHOC error" in unverified.reason && "No session" !in unverified.reason, unverified.reason)
            request.onExchangeEnded()
            assertEquals(staysPending, security.isMessage3Pending(), "$error")
        }
        assertFalse(security.protectRequest(request(), peer)!!.message.options.edhoc, "plain OSCORE from now on")
    }

    /** Errors that are no EDHOC message, such as OSCORE's 4.01 or a payload that does not parse, settle nothing. */
    @Test
    fun otherUnverifiedErrorsKeepMessage3() = runTest {
        val security = CombinedRequestSecurity(Toy, message3)
        security.protectRequest(request(), peer)!!.onExchangeEnded()
        val repeated = security.protectRequest(request(), peer)!!
        repeated.unprotectResponse(CoapMessage.response(repeated.message, CoapCode.UNAUTHORIZED))
        repeated.unprotectResponse(EdhocOverCoap.errorResponse(byteArrayOf(0x40)).toMessage(repeated.message.token))
        assertTrue(security.isMessage3Pending())
    }

    /** RFC 9668 §3.2.2 step 2.1, for RFC 9177 as well: a body's later blocks never carry message_3. */
    @Test
    fun laterBlocksOfEitherKindNeverCarryMessage3() = runTest {
        val alone = mutableListOf<ByteArray>()
        val security = combined { alone += it; CoapResponse.changed() }
        val qBlock = security.protectRequest(request { qBlock1(BlockOption(1, true, 2)) }, peer, 1152)!!
        assertFalse(qBlock.message.options.edhoc)
        assertTrue(alone.isEmpty(), "the body may hold the slot that message_3 needs")
        assertTrue(security.isMessage3Pending())

        val block1 = security.protectRequest(request { block1(BlockOption(1, true, 2)) }, peer, 1152)!!
        assertFalse(block1.message.options.edhoc)
        assertEquals(1, alone.size, "message_3 went ahead of it")
        assertFalse(security.isMessage3Pending())
    }

    /** RFC 9177 §7.2: a Non-confirmable body holds the NSTART slot, so its messages wait for nobody who may need it. */
    @Test
    fun aNonConfirmableQBlockMessageNeitherCarriesMessage3NorWaitsForIt() = runTest {
        val security = combined { CoapResponse.changed() }
        val message = request(64) { qBlock2(BlockOption(0, true, 6)) }.toBuilder()
            .apply { type = CoapMessageType.NON }.build()
        assertFalse(security.protectRequest(message, peer, 1152)!!.message.options.edhoc)

        val first = security.protectRequest(request(), peer, 1152)!!
        assertTrue(first.message.options.edhoc)
        assertFalse(withTimeout(1.seconds) { security.protectRequest(message, peer, 1152)!! }.message.options.edhoc)
        assertTrue(security.isMessage3Pending())
    }

    /** Before a Q-Block body message_3 goes alone, once, or the request under way with it is awaited. */
    @Test
    fun aBodyIsPreparedOnceMessage3IsAtTheServer() = runTest {
        val alone = mutableListOf<ByteArray>()
        val inner = mutableListOf<String>()
        val oscore = object : ClientMessageSecurity by Toy {
            override suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean): Boolean {
                inner += request.options.path
                return true
            }
        }
        val security = CombinedRequestSecurity(oscore, message3, LoggerFactory.Global, "/.well-known/edhoc") {
            alone += it
            CoapResponse.changed()
        }
        val toEdhoc = CoapMessage.request(CoapCode.POST) { options { uriPath(EdhocOverCoap.WELL_KNOWN_PATH) } }
        for (mayWait in listOf(true, false)) assertTrue(security.prepareBody(toEdhoc, peer, mayWait))
        assertFalse(security.prepareBody(request(), peer, mayWait = false))
        assertTrue(alone.isEmpty() && inner.isEmpty(), "message_3 in blocks does not wait for itself")

        val first = security.protectRequest(request(), peer, 1152)!!
        val prepared = async { security.prepareBody(request(), peer, mayWait = true) }
        delay(1.seconds)
        assertFalse(prepared.isCompleted)
        assertFalse(security.prepareBody(request(), peer, mayWait = false))
        first.onExchangeEnded()
        assertTrue(prepared.await())
        assertContentEquals(message3, alone.single(), "no response to the first one verified")
        assertFalse(security.isMessage3Pending())

        assertTrue(security.prepareBody(request(), peer, mayWait = false))
        assertTrue(security.prepareBody(toEdhoc, peer, mayWait = true))
        assertEquals(1, alone.size)
        assertEquals(listOf("/x", "/x", "/.well-known/edhoc"), inner, "the layer below is asked too")
    }

    /** Whoever cannot send message_3 alone refuses the body, and the next request brings message_3. */
    @Test
    fun withoutTheSequentialFlowABodyIsRefusedUntilARequestBroughtMessage3() = runTest {
        val security = CombinedRequestSecurity(Toy, message3)
        val failure = assertFailsWith<MessageSecurityException> {
            security.prepareBody(request(), peer, mayWait = true)
        }
        assertTrue("Confirmable" in failure.message.orEmpty(), failure.message)

        val first = security.protectRequest(request(), peer)!!
        assertTrue(first.message.options.edhoc)
        first.unprotectResponse(verified(first))
        assertTrue(security.prepareBody(request(), peer, mayWait = true))
    }

    /** Requests to the EDHOC resource go past a pending message_3, whose way they are, and are protected after it. */
    @Test
    fun requestsToTheEdhocResourceGoUnprotectedOnlyWhileMessage3IsPending() = runTest {
        val security = combined { CoapResponse.changed() }
        val toEdhoc = CoapMessage.request(CoapCode.POST) { options { uriPath(EdhocOverCoap.WELL_KNOWN_PATH) } }
        assertNull(security.protectRequest(toEdhoc, peer, 1152))
        assertTrue(security.isMessage3Pending())
        val first = security.protectRequest(request(), peer, 1152)!!
        assertNull(security.protectRequest(toEdhoc, peer, 1152), "and wait for nobody")
        first.unprotectResponse(verified(first))
        assertNotNull(security.protectRequest(toEdhoc, peer, 1152))
    }

    /** A decorator that does not pass onExchangeEnded on holds the other requests for a bounded time. */
    @Test
    fun aRequestNeverReportedAsEndedHoldsTheOthersForMaxTransmitWaitAtMost() = runTest {
        val alone = mutableListOf<ByteArray>()
        val security = combined { alone += it; CoapResponse.changed() }
        security.protectRequest(request(), peer, 1152)
        val second = async { security.protectRequest(request(), peer, 1152)!! }
        delay(92.seconds)
        assertFalse(second.isCompleted)
        delay(2.seconds)
        assertFalse(second.await().message.options.edhoc)
        assertEquals(1, alone.size)
    }

    /** Whoever sends message_3 alone may be cancelled at it; the next request takes over. */
    @Test
    fun aRequestCancelledWhileItSendsMessage3AloneLetsTheNextOneTry() = runTest {
        var sends = 0
        val hanging = CompletableDeferred<CoapResponse>()
        val security = combined { if (++sends == 1) hanging.await() else CoapResponse.changed() }
        val first = launch { security.protectRequest(request(1100), peer, 1152) }
        runCurrent()
        val second = async { security.protectRequest(request(), peer, 1152)!! }
        runCurrent()
        assertEquals(1, sends, "one at a time")
        first.cancelAndJoin()
        assertFalse(second.await().message.options.edhoc)
        assertEquals(2, sends)
    }

    /** A bound of this side says nothing about the server, so the others go on, each with its own try. */
    @Test
    fun aRequestRefusedOnThisSideFailsAlone() = runTest {
        var sends = 0
        val security = combined {
            delay(1.seconds)
            if (++sends == 1) throw CoapException("No place", CoapException.Reason.IDENTIFIERS_EXHAUSTED)
            CoapResponse.changed()
        }
        val outcomes = List(3) { async { runCatching { security.protectRequest(request(1100), peer, 1152)!! } } }
            .map { it.await() }

        val failure = assertIs<CoapException>(outcomes.first().exceptionOrNull())
        assertEquals(CoapException.Reason.IDENTIFIERS_EXHAUSTED, failure.reason)
        assertTrue(outcomes.drop(1).all { it.isSuccess }, "$outcomes")
        assertEquals(2, sends)
        assertFalse(security.isMessage3Pending())
    }

    /** A request the layer below sends in plaintext on purpose brings nothing and holds nobody. */
    @Test
    fun aRequestThatGoesUnprotectedCarriesNothing() = runTest {
        var isProtecting = false
        val sometimes = object : ClientMessageSecurity by Toy {
            override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int) =
                if (isProtecting) Toy.protectRequest(request, peer, maxMessageSize) else null
        }
        val security = CombinedRequestSecurity(sometimes, message3)
        assertNull(security.protectRequest(request(), peer))
        isProtecting = true
        assertTrue(security.protectRequest(request(), peer)!!.message.options.edhoc)
    }

    // ---------------------------------------------------------------- the server

    private class Repeating(
        val contexts: CountingContexts,
        val edhoc: EdhocServer,
        val server: CombinedRequestServer,
        val client: CombinedRequestSecurity,
    )

    /** A client that attaches message_3 again, as implementations without the sequential fallback do. */
    private suspend fun repeating(resolver: ((CredentialResolver) -> CredentialResolver)? = null): Repeating {
        val peers = Peers.create(crypto)
        val contexts = CountingContexts()
        val trusted = peers.trustingClient()
        val edhoc = EdhocServer(peers.responderConfig(credentialResolver = resolver?.invoke(trusted) ?: trusted), crypto, contexts)
        val initiator = EdhocInitiator(peers.initiatorConfig(), crypto)
        val resource = CoapUri.parse("coap://192.0.2.1/.well-known/edhoc")
        initiator.processMessage2(edhoc.handle(EdhocOverCoap.message1Request(resource, initiator.createMessage1()).payload, peer, null).payload)
        val (message3, session) = initiator.createMessage3()
        val client = CombinedRequestSecurity(OscoreClient(session.oscoreContext(crypto)), message3)
        return Repeating(contexts, edhoc, CombinedRequestServer(edhoc, OscoreServer(contexts)), client)
    }

    /** RFC 9668 §7: message_3 is processed once; the OSCORE part of its repeat counts as any request. */
    @Test
    fun aRepeatedCombinedRequestIsVerifiedAsPlainOscore() = runTest {
        val setup = repeating()
        val first = setup.client.protectRequest(request(), peer)!!
        assertEquals("/x", setup.server.unprotectRequest(first.message, peer)!!.message.options.path)
        val context = setup.contexts.find(kidOf(first), null)
        first.onExchangeEnded() // its answer never came

        val second = setup.client.protectRequest(request(), peer)!!
        assertTrue(second.message.options.edhoc)
        val elsewhere = Endpoint.Udp("198.51.100.9", 1024)
        val verified = setup.server.unprotectRequest(second.message, elsewhere)!!
        assertEquals("/x", verified.message.options.path, "the context is bound to no address")
        assertSame(context, setup.contexts.find(kidOf(second), null), "no second context")

        val replay = assertFailsWith<MessageSecurityException> { setup.server.unprotectRequest(second.message, peer) }
        assertEquals("Replay detected", replay.diagnostic)
        val garbled = second.message.toBuilder().apply { payload = payload.also { it[it.size - 1] = (it.last() + 1).toByte() } }.build()
        assertFailsWith<MessageSecurityException> { setup.server.unprotectRequest(garbled, peer) }
    }

    /** The repeat comes while the server still processes message_3: it waits for the context instead of failing. */
    @Test
    fun aRepeatThatOvertakesTheCompletionWaitsForTheContext() = runTest {
        val resolving = CompletableDeferred<Unit>()
        val gate = CompletableDeferred<Unit>()
        val setup = repeating { trusted ->
            CredentialResolver {
                resolving.complete(Unit)
                gate.await()
                trusted.resolve(it)
            }
        }
        val first = setup.client.protectRequest(request(), peer)!!
        val completing = async { setup.server.unprotectRequest(first.message, peer) }
        resolving.await()
        first.onExchangeEnded()
        val second = setup.client.protectRequest(request(), peer)!!
        val repeated = async { setup.server.unprotectRequest(second.message, peer) }
        val alone = async {
            val (id, message) = kidOf(second) to CborReader(second.message.payload).readEncodedItem()
            setup.edhoc.handle(ConnectionIdentifier(id).encode() + message, peer, null)
        }
        delay(1.seconds)
        assertFalse(repeated.isCompleted)
        assertFalse(alone.isCompleted, "no session is the answer only once the context is there")

        gate.complete(Unit)

        assertNotNull(completing.await())
        assertEquals("/x", repeated.await()!!.message.options.path)
        assertEquals(CoapCode.BAD_REQUEST, alone.await().code)
        assertEquals(1, setup.contexts.added)
    }

    private fun kidOf(request: ProtectedRequest): ByteArray =
        OscoreOptionValue.decode(request.message.options.oscore!!).kid!!
}
