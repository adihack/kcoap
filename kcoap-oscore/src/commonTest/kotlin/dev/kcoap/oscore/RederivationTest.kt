package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TestTimeSource
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield

/**
 * RFC 8613 Appendix B.2 message by message: [ClientRederivation] and [ServerRederivation] against each other, and each
 * against a second, plain implementation of the text, in which this test derives every context itself.
 */
class RederivationTest {
    private val crypto = NonceRecorder(InstantCrypto(DefaultCryptoBackend()))
    private val peer = Endpoint.Udp("192.0.2.1", 5683)
    private val secret = "0102030405060708090a0b0c0d0e0f10".hexToBytes()
    private val salt = "9e7ca92223786340".hexToBytes()
    private val clientParameters = SecurityContextParameters(secret, byteArrayOf(0x0a), byteArrayOf(0x0b), salt)
    private val serverParameters = SecurityContextParameters(secret, byteArrayOf(0x0b), byteArrayOf(0x0a), salt)
    private val clock = TestTimeSource()

    /** With a clock of its own, so that a test that moves [clock] ages what the server keeps. */
    private fun association(clock: TestTimeSource = TestTimeSource()) =
        ClientRederivation(clientParameters, crypto, clock)

    private fun repository(crypto: CryptoBackend = this.crypto) =
        ServerRederivation(listOf(serverParameters), crypto, clock)

    private fun request(code: CoapCode = CoapCode.GET, noResponse: Int? = null) = CoapMessage.request(code) {
        messageId = 1
        token = "a1".hexToBytes()
        options {
            uriPath("lights")
            noResponse?.let { noResponse(it) }
        }
    }

    private suspend fun OscoreClient.protect(request: CoapMessage = request()): ProtectedRequest =
        assertNotNull(protectRequest(request, peer))

    private suspend fun OscoreServer.unprotect(request: ProtectedRequest): UnprotectedRequest =
        assertNotNull(unprotectRequest(request.message, peer))

    private suspend fun UnprotectedRequest.answer(code: CoapCode = CoapCode.CONTENT): CoapMessage =
        protectResponse(CoapMessage.response(message, code))

    /** What a server sends for [this]: the answer of the security layer, or else a 2.05. */
    private suspend fun UnprotectedRequest.reply(): CoapMessage =
        protectResponse(challenge ?: CoapMessage.response(message, CoapCode.CONTENT))

    private fun kidContextOf(message: CoapMessage): ByteArray? =
        OscoreOptionValue.decode(assertNotNull(message.options.oscore)).kidContext

    /** One request until a resource answers it, sent again whenever the client is told to; how many it took. */
    private suspend fun exchange(client: OscoreClient, server: OscoreServer, request: CoapMessage = request()): Int {
        repeat(3) { sent ->
            val protected = client.protect(request)
            val response = protected.verified(server.unprotect(protected).reply())
            if (response.code == CoapCode.CONTENT) return sent + 1
            assertEquals(CoapCode.UNAUTHORIZED, response.code)
            assertNotNull(response.options.echo, "the stack repeats a request for an Echo value only")
        }
        error("No answer after three requests")
    }

    /** Runs [attempt], which a peer without the Master Secret or with old messages caused: it is refused, no more. */
    private suspend fun assertRefused(attempt: suspend () -> Unit): MessageSecurityException =
        assertFailsWith { attempt() }

    // The protocol (Appendix B.2)

    @Test
    fun rfc8613AppendixB2AClientAndAServerWithoutStateAgreeOnAContext() = runTest {
        val client = OscoreClient(association())
        val server = OscoreServer(repository())

        // Step 1: R1, wrapped in a CBOR byte string.
        val request1 = client.protect()
        val r1 = kidContextOf(request1.message)!!.let {
            assertEquals("48", it.copyOf(1).toHex())
            it.copyOfRange(1, it.size)
        }
        assertEquals(8, r1.size)

        // Step 2: a protected 4.01 with R2 that no resource sees, and nothing else outside or inside.
        val unknown = server.unprotect(request1)
        assertEquals(CoapCode.UNAUTHORIZED, assertNotNull(unknown.challenge).code)
        val response1 = unknown.reply()
        val option = OscoreOptionValue.decode(response1.options.oscore!!)
        assertNull(option.kid)
        assertNull(option.partialIv, "it has the nonce of request #1")
        val r2 = option.kidContext!!.let {
            assertEquals("50", it.copyOf(1).toHex())
            it.copyOfRange(1, it.size)
        }
        assertEquals(16, r2.size, "S2 || HMAC(K_HMAC, S2) (Appendix B.2.1)")
        val (binding, _) = byHand(clientParameters, r1, request1)
        val second = binding.inContext(context(clientParameters, r2 + r1))
        val (inner, _) = OscoreProtection.unprotectResponse(second, response1)
        assertEquals(CoapCode.UNAUTHORIZED, inner.code)
        assertEquals(0, inner.payload.size)
        assertEquals(0, inner.options.size)

        // Step 3: R2 || R3, wrapped.
        assertEquals(CoapCode.UNAUTHORIZED, request1.verified(response1).code)
        val request2 = client.protect()
        val id3 = kidContextOf(request2.message)!!.let {
            assertEquals("5818", it.copyOf(2).toHex())
            it.copyOfRange(2, it.size)
        }
        assertContentEquals(r2, id3.copyOf(16))

        // Step 4: processed, and answered in the third context.
        val known = server.unprotect(request2)
        assertNull(known.challenge)
        assertEquals("lights", known.message.options.uriPath.single())
        assertEquals(OscoreIdentity(byteArrayOf(0x0a), null), known.identity)
        val response2 = known.answer()
        assertNull(kidContextOf(response2))

        // Step 5: the context is established, and names itself without the wrapping from now on.
        assertEquals(CoapCode.CONTENT, request2.verified(response2).code)
        val next = client.protect()
        assertContentEquals(id3, kidContextOf(next.message))
        assertNull(server.unprotect(next).challenge)
        crypto.assertNoNonceUsedTwice(expected = 5)
    }

    /** The context that the text of the RFC asks for, with [id] as ID Context. */
    private suspend fun context(like: SecurityContextParameters, id: ByteArray) = ephemeralContext(
        SecurityContextParameters(secret, like.senderId, like.recipientId, salt, id, includeIdContext = true),
        crypto,
    )

    /** The binding of [request] as a client with [parameters] has it that derived the context of [id] itself. */
    private suspend fun byHand(
        parameters: SecurityContextParameters,
        id: ByteArray,
        request: ProtectedRequest,
    ): Pair<RequestBinding, SecurityContext> {
        val context = context(parameters, id)
        val piv = OscoreOptionValue.decode(request.message.options.oscore!!).partialIv!!
        val kid = parameters.senderId
        val nonce = context.nonce(kid, piv)
        val binding = RequestBinding(
            context, kid, piv, nonce, isObserveRegistration = false, allowsSeveralResponses = false,
        )
        return binding to context
    }

    /** [id] in place of the 'kid context' of [request], for a client that wraps it another way. */
    private fun named(request: CoapMessage, id: ByteArray): CoapMessage {
        val option = OscoreOptionValue.decode(request.options.oscore!!)
        val renamed = OscoreOptionValue(option.partialIv, option.kid, id)
        return request.toBuilder().options { oscore(renamed.encode()) }.build()
    }

    /** §5: "the server SHALL use a security context with that ID Context", and no context here has an empty one. */
    @Test
    fun rfc8613Section5AnEmptyIdContextIsNotNone() = runTest {
        val client = OscoreClient(association())
        val server = OscoreServer(repository())
        exchange(client, server)
        val request = client.protect().message

        for (empty in listOf("", "40")) {
            val refusal = assertRefused { server.unprotectRequest(named(request, empty.hexToBytes()), peer) }
            assertEquals(CoapCode.UNAUTHORIZED, refusal.responseCode)
        }
        assertNotNull(server.unprotectRequest(request, peer))
    }

    /**
     * A server that lost the context may know request #1 by its wrapped 'kid context' only, as step 1 has it, and
     * answers any other with an unprotected error (§8.2) or not at all. So the ID is wrapped again after a request like
     * that, until the next response verifies. Neither says anything of the context, which stays (ADR 0008).
     */
    @Test
    fun rfc8613AppendixB2AnIdIsWrappedAgainAfterARequestThatGotNoVerifiedAnswer() = runTest {
        val client = OscoreClient(association())
        val server = OscoreServer(repository())
        exchange(client, server)
        val id = assertNotNull(kidContextOf(client.protect().message))
        val error = CoapMessage.build {
            code = CoapCode.BAD_REQUEST
            token = "a1".hexToBytes()
        }
        for (isAnswered in listOf(true, false)) {
            val unanswered = client.protect()
            assertContentEquals(id, kidContextOf(unanswered.message))
            if (isAnswered) assertIs<ResponseVerification.Unverified>(unanswered.unprotectResponse(error))
            unanswered.onExchangeEnded()

            val next = client.protect()
            assertContentEquals(Rederivation.wrap(id), kidContextOf(next.message))
            val received = server.unprotect(next)
            assertNull(received.challenge, "the context is the same")
            next.verified(received.answer())
            next.onExchangeEnded()
        }

        // The answer to a later request says that the server has the context, and one that wants none proves nothing.
        val overtaken = client.protect()
        assertEquals(1, exchange(client, server))
        overtaken.onExchangeEnded()
        client.protect(request(CoapCode.PUT, noResponse = 26)).onExchangeEnded()
        assertContentEquals(id, kidContextOf(client.protect().message))
    }

    /**
     * And the other way round: a server that has the context may know it by the bare ID only and refuse the wrapped one.
     * Then the next request carries the bare ID, so that one that got lost does not make every other one fail.
     */
    @Test
    fun rfc8613AppendixB2AWrappedIdThatNobodyAnswersIsNotWrappedTheNextTime() = runTest {
        val client = OscoreClient(association())
        exchange(client, OscoreServer(repository()))
        val id = assertNotNull(kidContextOf(client.protect().message))
        repeat(2) {
            for (expected in listOf(id, Rederivation.wrap(id))) {
                val unanswered = List(2) { client.protect() }
                unanswered.forEach { assertContentEquals(expected, kidContextOf(it.message)) }
                unanswered.forEach { it.onExchangeEnded() }
            }
        }

        // Before the server is known to have the context the ID is always wrapped (steps 1 and 3).
        val first = OscoreClient(association())
        repeat(3) {
            val request1 = first.protect()
            assertNotNull(Rederivation.unwrap(assertNotNull(kidContextOf(request1.message))))
            request1.onExchangeEnded()
        }
    }

    /** Step 1 is optional: a server that lost the context begins with step 2, with the ID Context wrapped or not. */
    @Test
    fun rfc8613AppendixB2AServerAnswersAnyClientThatDoesWhatTheTextSays() = runTest {
        for ((id1, isWrapped) in listOf("11" to true, "112233445566778899" to false, "aa".repeat(200) to true)) {
            val server = OscoreServer(repository())
            val first = context(clientParameters, id1.hexToBytes())
            val (request1, binding) = OscoreProtection.protectRequest(first, request())
            val sent = named(request1, id1.hexToBytes().let { if (isWrapped) Rederivation.wrap(it) else it })
            val response1 = assertNotNull(server.unprotectRequest(sent, peer)).reply()

            val r2 = Rederivation.unwrap(kidContextOf(response1)!!)!!
            val second = binding.inContext(context(clientParameters, r2 + id1.hexToBytes()))
            assertEquals(CoapCode.UNAUTHORIZED, OscoreProtection.unprotectResponse(second, response1).first.code)

            // Without an R3 it is no request #2.
            val (incomplete, _) = OscoreProtection.protectRequest(context(clientParameters, r2), request())
            val again = assertNotNull(server.unprotectRequest(named(incomplete, Rederivation.wrap(r2)), peer))
            assertEquals(CoapCode.UNAUTHORIZED, assertNotNull(again.challenge).code)

            val id3 = r2 + byteArrayOf(9)
            val (request2, binding2) = OscoreProtection.protectRequest(context(clientParameters, id3), request())
            val known = assertNotNull(server.unprotectRequest(named(request2, Rederivation.wrap(id3)), peer))
            assertNull(known.challenge)
            assertEquals(CoapCode.CONTENT, OscoreProtection.unprotectResponse(binding2, known.answer()).first.code)
        }
    }

    /** "Wrapped in a CBOR bstr" is that and nothing after it. Anything else is an ID Context that is not wrapped. */
    @Test
    fun rfc8613AppendixB2AWrappedIdIsOneByteString() {
        val id = ByteArray(24) { it.toByte() }
        assertContentEquals(id, Rederivation.unwrap(Rederivation.wrap(id)))
        assertContentEquals(ByteArray(0), Rederivation.unwrap("40".hexToBytes()))
        for (other in listOf("", "00", "4801", "420102ff", "5f4101ff", "6161", "8141ff", "f6")) {
            assertNull(Rederivation.unwrap(other.hexToBytes()), other)
        }
    }

    /**
     * The client puts R2 in front of the ID Context that it sends unwrapped later. It must not look like a wrapped one,
     * and the nonce of the request serves one response only.
     */
    @Test
    fun rfc8613AppendixB2AnR2NeverLooksLikeAWrappedIdContext() = runTest {
        val server = OscoreServer(repository())
        val request1 = OscoreClient(association()).protect()
        repeat(100) {
            val unknown = server.unprotect(request1)
            val r2 = Rederivation.unwrap(kidContextOf(unknown.reply())!!)!!
            assertTrue(r2[0].toInt() and 0xE0 != 0x40, "R2 ${r2.toHex()}")
            assertRefused { unknown.reply() }
        }
    }

    /** R2 may have any length up to 32 bytes, and response #1 a Partial IV of its own: the text leaves both open. */
    @Test
    fun rfc8613AppendixB2AClientFollowsAnyServerThatDoesWhatTheTextSays() = runTest {
        fun overhead(protected: CoapMessage) =
            UdpMessageCodec.encode(protected).size - UdpMessageCodec.encode(request()).size
        for ((r2, newPartialIv) in listOf("22" to false, "2222222222222222" to true, "b2".repeat(32) to false)) {
            val client = OscoreClient(association())
            val request1 = client.protect()
            val r1 = Rederivation.unwrap(kidContextOf(request1.message)!!)!!
            val verified = OscoreProtection.unprotectRequest(request1.message) { _, _ -> context(serverParameters, r1) }
            val second = verified.binding.inContext(context(serverParameters, r2.hexToBytes() + r1))
            val refusal = CoapMessage.response(verified.message, CoapCode.UNAUTHORIZED)
            val kidContext = Rederivation.wrap(r2.hexToBytes())
            val response1 = OscoreProtection.protectResponse(second, refusal, newPartialIv, kidContext)
            assertEquals(CoapCode.UNAUTHORIZED, request1.verified(response1).code)

            val request2 = client.protect()
            val id3 = Rederivation.unwrap(kidContextOf(request2.message)!!)!!
            assertEquals(r2, id3.copyOf(r2.length / 2).toHex())
            assertEquals(8, id3.size - r2.length / 2, "R3")
            val third = context(serverParameters, id3)
            val processed = OscoreProtection.unprotectRequest(request2.message) { _, _ -> third }
            val content = CoapMessage.response(processed.message, CoapCode.CONTENT)
            val response2 = OscoreProtection.protectResponse(processed.binding, content, newPartialIv)
            assertEquals(CoapCode.CONTENT, request2.verified(response2).code)
            val overhead2 = overhead(request2.message)
            assertTrue(overhead2 <= 60, "kcoap-coap keeps 64 bytes free for it: $overhead2")
            assertTrue(overhead(client.protect().message) < overhead(request2.message))
        }
    }

    /** §3.2: the algorithms and the replay window are the ones of the parameters, in all three contexts. */
    @Test
    fun rfc8613Section3_2EveryContextHasTheAlgorithmsOfTheParameters() = runTest {
        fun parameters(sender: Int, recipient: Int, id: ByteArray? = null) = SecurityContextParameters(
            secret, byteArrayOf(sender.toByte()), byteArrayOf(recipient.toByte()), salt, id,
            AeadAlgorithm.A128GCM, HashAlgorithm.SHA_384, includeIdContext = id != null, replayWindowSize = 5,
        )
        val client = OscoreClient(ClientRederivation(parameters(1, 2), crypto))
        val clients = ServerRederivation(listOf(parameters(2, 1)), crypto)
        val request1 = client.protect()
        val r1 = Rederivation.unwrap(kidContextOf(request1.message)!!)!!
        val byHand = ephemeralContext(parameters(2, 1, r1), crypto)
        OscoreProtection.unprotectRequest(request1.message) { _, _ -> byHand }

        val first = assertNotNull(clients.find(byteArrayOf(1), kidContextOf(request1.message)))
        assertEquals(5, first.replayWindowSize)
        assertEquals(2, exchange(client, OscoreServer(clients)))
        val third = assertNotNull(clients.find(byteArrayOf(1), null))
        assertEquals(5, third.replayWindowSize)
        val request = client.protect()
        val expected = ephemeralContext(parameters(2, 1, kidContextOf(request.message)), crypto)
        OscoreProtection.unprotectRequest(request.message) { _, _ -> expected }
    }

    @Test
    fun rfc8613AppendixB2TheTwoAgreeAgainAfterARestartOfEither() = runTest {
        var client = OscoreClient(association())
        var server = OscoreServer(repository())
        assertEquals(2, exchange(client, server))
        assertEquals(1, exchange(client, server), "with a context one request is enough")

        client = OscoreClient(association())
        assertEquals(2, exchange(client, server), "the client restarted")
        assertEquals(1, exchange(client, server))

        server = OscoreServer(repository())
        assertEquals(2, exchange(client, server), "the server restarted")
        assertEquals(1, exchange(client, server))

        client = OscoreClient(association())
        server = OscoreServer(repository())
        assertEquals(2, exchange(client, server), "both restarted")
        assertEquals(1, exchange(client, server))
        crypto.assertNoNonceUsedTwice()
    }

    /** Whatever gets lost, the client begins or goes on with a request it sends again under a new Partial IV. */
    @Test
    fun rfc8613AppendixB2AnyOfTheFourMessagesMayGetLost() = runTest {
        val client = OscoreClient(association())
        val server = OscoreServer(repository())
        client.protect().onExchangeEnded()
        server.unprotect(client.protect()).reply()
        val request1 = client.protect()
        request1.verified(server.unprotect(request1).reply())
        client.protect()
        server.unprotect(client.protect()).reply()

        assertEquals(1, exchange(client, server), "the server has the context since the request before")
        crypto.assertNoNonceUsedTwice()
    }

    /** The first response #1 decides on the context of all the requests that went out before it. */
    @Test
    fun rfc8613AppendixB2RequestsOfTheSameTimeEndInOneContext() = runTest {
        val association = association()
        val client = OscoreClient(association)
        val server = OscoreServer(repository())
        val first = List(5) { client.protect() }
        assertEquals(1, first.map { kidContextOf(it.message)!!.toHex() }.toSet().size, "one R1")
        val answers = first.map { server.unprotect(it).reply() }
        assertEquals(5, answers.map { kidContextOf(it)!!.toHex() }.toSet().size, "R2 MUST NOT be reused")
        val second = first.zip(answers).reversed().map { (request, answer) ->
            assertEquals(CoapCode.UNAUTHORIZED, request.verified(answer).code)
            client.protect()
        }
        assertEquals(1, second.map { kidContextOf(it.message)!!.toHex() }.toSet().size, "one R3")
        // In any order, and the first to arrive is request #2.
        second.reversed().map { it to server.unprotect(it) }.forEach { (request, received) ->
            assertNull(received.challenge)
            assertEquals(CoapCode.CONTENT, request.verified(received.answer()).code)
        }
        crypto.assertNoNonceUsedTwice()
    }

    // What an attacker can cause (Appendix B.2.2)

    @Test
    fun rfc8613AppendixB2AReplayedRequest1IsNeverProcessedAndCostsTheClientNothing() = runTest {
        val client = OscoreClient(association())
        val server = OscoreServer(repository())
        val recorded = client.protect()
        assertNotNull(server.unprotect(recorded).challenge)
        assertNotNull(server.unprotect(recorded).challenge, "before the run is over")
        recorded.verified(server.unprotect(recorded).reply())
        val request2 = client.protect()
        assertNotNull(server.unprotect(recorded).challenge, "between response #1 and request #2")
        assertNull(server.unprotect(request2).challenge, "the K_HMAC is the same still")

        repeat(3) { assertNotNull(server.unprotect(recorded).reply(), "after the run") }

        assertEquals(1, exchange(client, server), "the client keeps its context")
        assertNotNull(OscoreServer(repository()).unprotect(recorded).challenge, "after a restart")
        crypto.assertNoNonceUsedTwice()
    }

    @Test
    fun rfc8613AppendixB2AReplayedRequest2IsNeverProcessedAgain() = runTest {
        val client = OscoreClient(association())
        val server = OscoreServer(repository())
        val request1 = client.protect()
        request1.verified(server.unprotect(request1).reply())
        val recorded = client.protect(request(CoapCode.POST))
        assertNull(server.unprotect(recorded).challenge)

        val refusal = assertRefused { server.unprotect(recorded) }
        assertEquals(OscoreError.REPLAY, assertIs<OscoreException>(refusal.cause).error, "the replay window has it")

        // Once a later run replaced the context, or the server restarted, it is one that the server does not know.
        val restarted = OscoreClient(association())
        assertEquals(2, exchange(restarted, server))
        val another = OscoreServer(repository())
        repeat(2) {
            assertNotNull(server.unprotect(recorded).reply())
            assertNotNull(another.unprotect(recorded).reply())
        }
        assertEquals(1, exchange(restarted, server))
    }

    /** A request #2 whose run another one completed first is not taken: its R2 is used. */
    @Test
    fun rfc8613AppendixB2AnR2IsGoneOnceARunCompleted() = runTest {
        val server = OscoreServer(repository())
        val (one, two) = OscoreClient(association()) to OscoreClient(association())
        for (client in listOf(one, two)) client.protect().let { it.verified(server.unprotect(it).reply()) }
        assertNull(server.unprotect(one.protect()).challenge)

        assertNotNull(server.unprotect(two.protect()).challenge, "it has to run the protocol again")
    }

    /**
     * Two copies of request #2, or two requests of the client, that arrive at the same time: the server derives a
     * context for each, and only one of them becomes the client's. The others go through its replay window. They meet
     * when each is about to verify, and when each found that it has the server's R2.
     */
    @Test
    fun rfc8613AppendixB2CopiesOfRequest2AtTheSameTimeAreProcessedOnce() = runTest {
        for (atR2 in listOf(false, true)) copiesOfRequest2(Gate(crypto, atR2))
    }

    private suspend fun TestScope.copiesOfRequest2(gate: Gate) {
        val client = OscoreClient(association())
        val server = OscoreServer(repository(gate))
        val request1 = client.protect()
        request1.verified(server.unprotect(request1).reply())
        val request2 = client.protect(request(CoapCode.POST))
        val another = client.protect(request(CoapCode.POST))

        gate.close()
        val sent = listOf(request2, request2, another, request2)
        val arrivals = sent.map { async { runCatching { server.unprotect(it) } } }
        while (gate.waiting < arrivals.size) yield()
        gate.open()
        val results = arrivals.map { it.await() }

        assertTrue(results[2].isSuccess)
        val ofCopies = results.filterIndexed { index, _ -> index != 2 }
        assertEquals(1, ofCopies.count { it.isSuccess }, "one of the three copies")
        assertTrue(results.mapNotNull { it.getOrNull() }.all { it.challenge == null })
        assertEquals(1, exchange(client, server), "and both sides have the same context")
    }

    /** Holds up whoever derives a context, or with [atR2] checks an R2, while it is closed. */
    private class Gate(
        private val delegate: CryptoBackend,
        private val atR2: Boolean = false,
    ) : CryptoBackend by delegate {
        private var opened = CompletableDeferred(Unit)
        var waiting = 0
            private set

        fun close() {
            opened = CompletableDeferred()
        }

        fun open() {
            opened.complete(Unit)
        }

        override suspend fun aead(algorithm: AeadAlgorithm, key: ByteArray): Aead {
            if (!atR2) pass()
            return delegate.aead(algorithm, key)
        }

        /** Held up afterwards, since the server wipes the key once a run completed. */
        override suspend fun hmac(algorithm: HashAlgorithm, key: ByteArray, data: ByteArray): ByteArray =
            delegate.hmac(algorithm, key, data).also { if (atR2 && data.size == Rederivation.NONCE_LENGTH) pass() }

        private suspend fun pass() {
            if (!opened.isCompleted) waiting++
            opened.await()
        }
    }

    @Test
    fun rfc8613AppendixB2AResponse1BelongsToOneRequest() = runTest {
        val client = OscoreClient(association())
        val server = OscoreServer(repository())
        val (one, two) = client.protect() to client.protect()
        val response1 = server.unprotect(one).reply()

        assertRefused { two.verified(response1) }
        assertEquals(CoapCode.UNAUTHORIZED, one.verified(response1).code)
        assertRefused { one.verified(response1) }
        // Another answer to a copy of the request does not count either: a request has one.
        assertRefused { one.verified(server.unprotect(one).reply()) }
    }

    /** §8.4.2: what a server without the context says to a copy of a registration does not end the observation. */
    @Test
    fun rfc8613AppendixB2ARegistrationThatWasAnsweredTakesNoR2() = runTest {
        for (isFirstLost in listOf(false, true)) {
            val client = OscoreClient(association())
            val server = OscoreServer(repository())
            exchange(client, server)
            val registration = client.protect(request().toBuilder().options { observe(0) }.build())
            val observer = server.unprotect(registration)
            suspend fun notification() = observer.protectResponse(
                CoapMessage.response(observer.message, CoapCode.CONTENT) { options { observe(1) } },
            )
            if (isFirstLost) notification()
            registration.verified(notification())

            val restarted = OscoreServer(repository())
            assertRefused { registration.verified(restarted.unprotect(registration).reply()) }

            assertEquals(CoapCode.CONTENT, registration.verified(notification()).code)
            assertEquals(1, exchange(client, server), "in the same context")
        }
    }

    /** Only a 4.01 says that a server does not know a context, and only a verified one. */
    @Test
    fun rfc8613AppendixB2AForgedAnswerChangesNothing() = runTest {
        val client = OscoreClient(association())
        val server = OscoreServer(repository())
        exchange(client, server)
        val request = client.protect()
        val answer = server.unprotect(request).answer()
        fun forged(option: OscoreOptionValue) = answer.toBuilder().options { oscore(option.encode()) }.build()

        val malformed = listOf("", "00", "40", "4101", "48", "420102ff", "5f4101ff", "58210000", "f6", "01020304")
        for (kidContext in malformed + ("50" + "33".repeat(16))) {
            assertRefused { request.verified(forged(OscoreOptionValue(kidContext = kidContext.hexToBytes()))) }
        }
        assertRefused { request.verified(forged(OscoreOptionValue(kidContext = Rederivation.wrap(ByteArray(33))))) }
        val unverified = CoapMessage.response(request.message, CoapCode.UNAUTHORIZED)
        assertIs<ResponseVerification.Unverified>(request.unprotectResponse(unverified))

        assertEquals(CoapCode.CONTENT, request.verified(answer).code, "the answer still counts")
        assertEquals(1, exchange(client, server), "in the same context")
    }

    /** Of a server that has the Master Secret: another code than 4.01, or an R2 of a length that kcoap does not take. */
    @Test
    fun rfc8613AppendixB2AVerifiedAnswerThatIsNoResponse1IsDropped() = runTest {
        val unusable = listOf(8 to CoapCode.CONTENT, 0 to CoapCode.UNAUTHORIZED, 33 to CoapCode.UNAUTHORIZED)
        for ((length, code) in unusable) {
            val client = OscoreClient(association())
            val request1 = client.protect()
            val r1 = Rederivation.unwrap(kidContextOf(request1.message)!!)!!
            val verified = OscoreProtection.unprotectRequest(request1.message) { _, _ -> context(serverParameters, r1) }
            val r2 = ByteArray(length) { 7 }
            val answer = OscoreProtection.protectResponse(
                verified.binding.inContext(context(serverParameters, r2 + r1)),
                CoapMessage.response(verified.message, code), newPartialIv = false, Rederivation.wrap(r2),
            )

            assertRefused { request1.verified(answer) }

            val next = kidContextOf(client.protect().message)
            assertContentEquals(kidContextOf(request1.message), next, "$length bytes, $code: the same R1 still")
        }
    }

    /** A server that repeats the ID Context of the request in its response, wrapped or not, answers like any other. */
    @Test
    fun rfc8613Section8_4AResponseMayNameTheContextOfItsRequest() = runTest {
        val client = OscoreClient(association())
        val server = OscoreServer(repository())
        exchange(client, server)
        for (wrap in listOf(true, false)) {
            val request = client.protect()
            val id = kidContextOf(request.message)!!
            val option = OscoreOptionValue(kidContext = if (wrap) Rederivation.wrap(id) else id)
            val answer = server.unprotect(request).answer().toBuilder().options { oscore(option.encode()) }.build()

            assertEquals(CoapCode.CONTENT, request.verified(answer).code)
        }
    }

    // Which requests may go again

    /**
     * Whoever is on the path holds the response to a POST back, waits until the server restarts, and sends a copy of
     * the request. The answer to that verifies, but does not say that the POST was never processed.
     */
    @Test
    fun rfc8613AppendixB2APostThatMayHaveRunIsNotSentAgain() = runTest {
        val client = OscoreClient(association())
        exchange(client, OscoreServer(repository()))

        for (code in listOf(CoapCode.POST, CoapCode.PATCH)) {
            val request = client.protect(request(code))
            val restarted = OscoreServer(repository())
            val reply = restarted.unprotect(request).reply()
            val outcome = assertIs<ResponseVerification.Unverified>(request.unprotectResponse(reply))
            assertEquals(CoapCode.UNAUTHORIZED, outcome.message.code)
            assertEquals(1, exchange(client, restarted, request(code)), "the next request is request #2")
        }
        for (code in listOf(CoapCode.GET, CoapCode.FETCH, CoapCode.PUT, CoapCode.DELETE, CoapCode.IPATCH)) {
            assertEquals(2, exchange(client, OscoreServer(repository()), request(code)))
        }
    }

    /**
     * Where the clock of the client stands still while the device sleeps, it takes an R2 for newer than it is. The
     * server answers with another one then, and a POST that may not go again does not run into the same with every
     * sleep.
     */
    @Test
    fun rfc8613AppendixB2AClientWhoseClockStandsStillIsNotCaughtInOldR2() = runTest {
        val client = OscoreClient(association())
        exchange(client, OscoreServer(repository()))
        val restarted = OscoreServer(repository())
        val outcomes = List(4) {
            clock += 300.seconds
            runCatching { exchange(client, restarted, request(CoapCode.POST)) }.isSuccess
        }
        assertEquals(listOf(false, false, true, true), outcomes)
    }

    /** An R2 that the server may not take any more for a request that begins now is not used (Appendix B.2.1). */
    @Test
    fun rfc8613AppendixB2AnR2IsNotUsedForLong() = runTest {
        for ((wait, isUsed) in listOf(44 to true, 45 to false)) {
            val clientClock = TestTimeSource()
            val client = OscoreClient(association(clientClock))
            val server = OscoreServer(repository())
            val request1 = client.protect()
            clientClock += 200.seconds
            assertContentEquals(kidContextOf(request1.message), kidContextOf(client.protect().message), "R1 has no age")
            request1.verified(server.unprotect(request1).reply())
            clientClock += wait.seconds

            assertEquals(if (isUsed) 1 else 2, exchange(client, server, request(CoapCode.POST)), "after $wait s")
            clientClock += 200.seconds
            assertEquals(1, exchange(client, server), "nor has a context that the server has")
        }
    }

    /** In a context of R1 alone no server has processed anything, so any request goes again. */
    @Test
    fun rfc8613AppendixB2AFirstPostIsSentAgain() = runTest {
        assertEquals(2, exchange(OscoreClient(association()), OscoreServer(repository()), request(CoapCode.POST)))
    }

    /** Nobody would hear the 4.01 to a request that wants no response (RFC 7967), so it needs a context first. */
    @Test
    fun rfc7967ARequestWithoutAResponseNeedsAContextFirst() = runTest {
        val client = OscoreClient(association())
        val server = OscoreServer(repository())
        val silent = request(CoapCode.POST, noResponse = 26)
        assertRefused { client.protect(silent) }
        val request1 = client.protect(request(noResponse = 2))
        assertRefused { client.protect(silent) }

        request1.verified(server.unprotect(request1).reply())

        assertNull(server.unprotect(client.protect(silent)).challenge, "it may be request #2")
        assertEquals(1, exchange(client, server))
    }

    @Test
    fun rfc8613AppendixB2NoRequestGoesOutInAContextTheServerLost() = runTest {
        val client = OscoreClient(association())
        exchange(client, OscoreServer(repository()))
        val block = client.protect()
        assertNotNull(block.protectInSameContext(request(), 1152))
        val restarted = OscoreServer(repository())
        client.protect().let { it.verified(restarted.unprotect(it).reply()) }

        assertNull(block.protectInSameContext(request(), 1152))
        assertNotEquals(block.cacheScope, client.cacheScope(request(), peer))
    }

    /** RFC 9177 §4.3: a body waits for the request that brings the context, and fails when that ends without one. */
    @Test
    fun rfc8613AppendixB2ABodyWaitsNoLongerThanTheRequestUnderWay() = runTest {
        for (isAnswered in listOf(true, false)) {
            val client = OscoreClient(association())
            val server = OscoreServer(repository())
            assertRefused { client.prepareBody(request(CoapCode.PUT), peer, mayWait = true) }
            val request1 = client.protect()
            assertEquals(false, client.prepareBody(request(CoapCode.PUT), peer, mayWait = false))
            val body = async { runCatching { client.prepareBody(request(CoapCode.PUT), peer, mayWait = true) } }
            repeat(10) { yield() }
            assertTrue(body.isActive)

            if (isAnswered) request1.verified(server.unprotect(request1).reply())
            repeat(2) { request1.onExchangeEnded() }

            assertEquals(isAnswered, body.await().getOrNull() == true)
            assertEquals(isAnswered, client.prepareBody(request(CoapCode.PUT), peer, mayWait = false))
        }
    }

    /** The end of one request counts once, however often it is reported ([ProtectedRequest]). */
    @Test
    fun rfc8613AppendixB2ABodyWaitsForEveryRequestUnderWay() = runTest {
        val client = OscoreClient(association())
        val server = OscoreServer(repository())
        val (one, two) = client.protect() to client.protect()
        val body = async { client.prepareBody(request(CoapCode.PUT), peer, mayWait = true) }
        repeat(2) { one.onExchangeEnded() }
        repeat(10) { yield() }
        assertTrue(body.isActive)

        two.verified(server.unprotect(two).reply())

        assertTrue(body.await())
    }

    /** A decorator that does not pass onExchangeEnded on holds a body for a bounded time ([ProtectedRequest]). */
    @Test
    fun aRequestNeverReportedAsEndedHoldsABodyForMaxTransmitWaitAtMost() = runTest {
        val client = OscoreClient(association())
        client.protect()
        val body = async { runCatching { client.prepareBody(request(CoapCode.PUT), peer, mayWait = true) } }
        delay(92.seconds)
        assertTrue(body.isActive)
        delay(2.seconds)

        assertTrue(body.isCompleted)
        assertIs<MessageSecurityException>(body.await().exceptionOrNull())
    }

    @Test
    fun rfc8613AppendixB2ABodyDoesNotWaitForAContextThatWasGivenUp() = runTest {
        val association = association()
        val client = OscoreClient(association)
        val request1 = client.protect()
        val body = async { runCatching { client.prepareBody(request(CoapCode.PUT), peer, mayWait = true) } }
        repeat(10) { yield() }
        association.renew()
        repeat(10) { yield() }
        assertTrue(body.isActive, "another request may still bring a context")

        request1.onExchangeEnded()

        assertIs<MessageSecurityException>(body.await().exceptionOrNull())
    }

    // The two objects

    @Test
    fun rfc8613AppendixB2RenewBeginsWithANewR1() = runTest {
        val association = association()
        val client = OscoreClient(association)
        val server = OscoreServer(repository())
        exchange(client, server)
        val underWay = client.protect()
        association.renew()
        association.renew()

        assertEquals(CoapCode.CONTENT, underWay.verified(server.unprotect(underWay).reply()).code)
        assertEquals(9, kidContextOf(client.protect().message)!!.size, "a wrapped R1")
        assertEquals(2, exchange(client, server))
    }

    /** RFC 8613 §7.2.1: an endpoint without sequence numbers needs a new context, and this is a way to get one. */
    @Test
    fun rfc8613Section7_2_1AnExhaustedContextIsReplaced() = runTest {
        val association = association()
        val client = OscoreClient(association)
        val clients = repository()
        val server = OscoreServer(clients)
        exchange(client, server)
        association.contextFor(peer, request()).isExhausted = true
        assertEquals(2, exchange(client, server), "the client begins again")

        assertNotNull(clients.find(byteArrayOf(0x0a), null)).isExhausted = true
        assertNull(clients.find(byteArrayOf(0x0a), null))
        assertEquals(2, exchange(client, server), "the server answers with an R2")
        assertEquals(1, exchange(client, server))
    }

    @Test
    fun rfc8613AppendixB2ParametersWithAnIdContextAreRefused() = runTest {
        fun parameters(sender: Int, recipient: Int, id: ByteArray? = null) =
            SecurityContextParameters(secret, byteArrayOf(sender.toByte()), byteArrayOf(recipient.toByte()), salt, id)
        assertFailsWith<IllegalArgumentException> { ClientRederivation(parameters(1, 2, byteArrayOf(1)), crypto) }
        val withIdContext = listOf(parameters(1, 2, byteArrayOf(1)))
        val withOneIdTwice = listOf(parameters(1, 2), parameters(3, 2))
        assertFailsWith<IllegalArgumentException> { ServerRederivation(withIdContext, crypto) }
        assertFailsWith<IllegalArgumentException> { ServerRederivation(withOneIdTwice, crypto) }
        val server = ServerRederivation(emptyList(), crypto)
        assertFailsWith<IllegalArgumentException> { server.add(parameters(1, 2, ByteArray(0))) }
    }

    /** Neither says anything of the keys, and the names are those of the parameters. */
    @Test
    fun theyShowNoSecret() {
        assertEquals("ClientRederivation(${clientParameters.name})", association().toString())
        assertEquals("ServerRederivation", repository().toString())
    }

    // What the server keeps (Appendix B.2.1)

    /** For 93 seconds at least and three minutes at most, whenever the client began. */
    @Test
    fun rfc8613AppendixB2_1AnR2IsTakenForALimitedTime() = runTest {
        for ((wait, isTaken) in listOf(92 to true, 187 to false)) {
            val client = OscoreClient(association())
            val server = OscoreServer(repository())
            val request1 = client.protect()
            request1.verified(server.unprotect(request1).reply())
            clock += wait.seconds

            assertEquals(isTaken, server.unprotect(client.protect()).challenge == null, "after $wait s")
        }
    }

    /** A copy of an old request #1 that came before may have made the K_HMAC, which does not shorten the 93 seconds. */
    @Test
    fun rfc8613AppendixB2_1ARecordedRequest1ShortensNoOther() = runTest {
        val recorded = OscoreClient(association()).protect()
        for (before in listOf(0, 50, 92, 94, 185, 187)) {
            val client = OscoreClient(association())
            val server = OscoreServer(repository())
            server.unprotect(recorded)
            clock += before.seconds
            val request1 = client.protect()
            request1.verified(server.unprotect(request1).reply())
            clock += 92.seconds

            assertNull(server.unprotect(client.protect()).challenge, "$before s after the copy")
        }
    }

    /**
     * "After which K_HMAC is erased": once a run completed, once it expired, and with the client. However often
     * somebody sends the copy of a request #1, there are two at most.
     */
    @Test
    fun rfc8613AppendixB2_1TheKeyOfR2IsErased() = runTest {
        val keys = mutableListOf<ByteArray>()
        val recording = object : CryptoBackend by crypto {
            override suspend fun hmac(algorithm: HashAlgorithm, key: ByteArray, data: ByteArray): ByteArray {
                if (data.size == Rederivation.NONCE_LENGTH && keys.none { it === key }) keys += key
                return crypto.hmac(algorithm, key, data)
            }
        }
        fun kept() = keys.count { key -> key.any { it != 0.toByte() } }
        val clients = repository(recording)
        val server = OscoreServer(clients)
        val recorded = OscoreClient(association()).protect()
        repeat(2) { server.unprotect(recorded) }
        assertEquals(1, kept())
        exchange(OscoreClient(association()), server)
        assertEquals(0, kept(), "the run completed")

        repeat(5) {
            repeat(2) { server.unprotect(recorded) }
            assertEquals(if (it == 0) 1 else 2, kept())
            clock += 93.seconds
        }
        clock += 93.seconds
        server.unprotect(recorded)
        assertEquals(1, kept(), "those before expired")
        assertEquals(7, keys.size)

        clients.add(serverParameters)
        assertEquals(0, kept(), "the client was replaced")
        server.unprotect(recorded)
        assertEquals(1, kept())
        clients.remove(byteArrayOf(0x0a))
        assertEquals(0, kept(), "the client is gone")
    }

    /**
     * A server whose clients are of two kinds has a repository that asks both: this one, and one with contexts that have
     * a store or come from EDHOC. A client of several servers has an association for each.
     */
    @Test
    fun aRepositoryMayAskThisOneAndAnother() = runTest {
        val others = InMemoryContextRepository()
        val clients = repository()
        val both = SecurityContextRepository { recipientId, idContext ->
            others.find(recipientId, idContext) ?: clients.find(recipientId, idContext)
        }
        val server = OscoreServer(both)
        val secretOfAnother = ByteArray(16) { 3 }
        val elsewhere = Endpoint.Udp("192.0.2.2", 5683)
        others.add(ephemeralContext(SecurityContextParameters(secretOfAnother, byteArrayOf(1), byteArrayOf(2)), crypto))
        val other = OscoreClient(
            ephemeralContext(SecurityContextParameters(secretOfAnother, byteArrayOf(2), byteArrayOf(1)), crypto),
        )
        val servers = mapOf(peer to association())
        val client = OscoreClient({ peer, request -> servers[peer]?.contextFor(peer, request) })

        assertEquals(1, exchange(other, server))
        assertEquals(2, exchange(client, server))
        assertEquals(1, exchange(other, server))
        val registrations = listOf(client, other).map { server.unprotect(it.protect()) }
        assertEquals(listOf(true, true), registrations.map { it.isCurrent() })
        assertEquals(2, exchange(OscoreClient(association()), server))
        assertEquals(listOf(false, true), registrations.map { it.isCurrent() })
        assertRefused { client.protectRequest(request(), elsewhere) }
    }

    @Test
    fun aClientMayBeAddedReplacedAndRemoved() = runTest {
        val clients = ServerRederivation(emptyList(), crypto, clock)
        val server = OscoreServer(clients)
        val client = OscoreClient(association())
        val notFound = assertRefused { server.unprotect(client.protect()) }
        assertEquals(CoapCode.UNAUTHORIZED, notFound.responseCode)

        clients.add(serverParameters)
        assertEquals(2, exchange(client, server))
        val observation = server.unprotect(client.protect())
        observation.answer()
        assertTrue(observation.isCurrent())
        val pending = client.protect()

        assertTrue(clients.remove(byteArrayOf(0x0a)))
        assertEquals(false, clients.remove(byteArrayOf(0x0a)))
        assertEquals(false, observation.isCurrent(), "RFC 8613 §8.3: nothing more is protected for it")
        assertRefused { observation.answer() }
        assertEquals(CoapCode.UNAUTHORIZED, assertRefused { server.unprotect(pending) }.responseCode)

        clients.add(serverParameters)
        assertNotNull(server.unprotect(pending).challenge, "a new context is due")
        clients.add(SecurityContextParameters(ByteArray(16) { 1 }, byteArrayOf(0x0b), byteArrayOf(0x0a)))
        val refusal = assertRefused { server.unprotect(client.protect()) }
        assertEquals(CoapCode.BAD_REQUEST, refusal.responseCode, "another secret")
    }

    /** A client that is removed while its request is verified gets nothing any more. */
    @Test
    fun aClientThatIsRemovedMeanwhileIsRefused() = runTest {
        val gate = Gate(crypto)
        val clients = repository(gate)
        val server = OscoreServer(clients)
        val request = OscoreClient(association()).protect()
        gate.close()
        val arrival = async { runCatching { server.unprotect(request) } }
        while (gate.waiting < 1) yield()
        clients.remove(byteArrayOf(0x0a))
        gate.open()

        val refusal = assertIs<MessageSecurityException>(arrival.await().exceptionOrNull())
        assertEquals(CoapCode.UNAUTHORIZED, refusal.responseCode)
    }

    /** The order in which an application revokes a client for good, while a request of it is verified. */
    @Test
    fun aClientWhoseParametersAreDestroyedMeanwhileIsRefused() = runTest {
        for (atR2 in listOf(false, true)) {
            val gate = Gate(crypto, atR2)
            val parameters = SecurityContextParameters(secret, byteArrayOf(0x0b), byteArrayOf(0x0a), salt)
            val clients = ServerRederivation(listOf(parameters), gate, clock)
            val server = OscoreServer(clients)
            val request = OscoreClient(association()).protect()
            gate.close()
            val arrival = async { runCatching { server.unprotect(request) } }
            while (gate.waiting < 1) yield()
            clients.remove(byteArrayOf(0x0a))
            parameters.destroy()
            gate.open()

            val refusal = assertIs<MessageSecurityException>(arrival.await().exceptionOrNull())
            assertEquals(CoapCode.UNAUTHORIZED, refusal.responseCode)
        }
    }

    /** The parameters are gone, so there is nothing to derive from: the client is one the server does not know. */
    @Test
    fun aClientWithDestroyedParametersKeepsItsContextAndGetsNoOther() = runTest {
        val parameters = SecurityContextParameters(secret, byteArrayOf(0x0b), byteArrayOf(0x0a), salt)
        val server = OscoreServer(ServerRederivation(listOf(parameters), crypto))
        val client = OscoreClient(association())
        exchange(client, server)
        parameters.destroy()

        assertEquals(1, exchange(client, server))
        val refusal = assertRefused { server.unprotect(OscoreClient(association()).protect()) }
        assertEquals(CoapCode.UNAUTHORIZED, refusal.responseCode)
    }

    /**
     * What anybody can send: another 'kid context' each time. Nothing of it stays, and one message costs a derivation
     * and a decryption, or two derivations when it is a copy of the client's.
     */
    @Test
    fun rfc8613AppendixB2_2TheWorkOfAMessageHasALimitAndNothingStays() = runTest {
        val counting = CountingCrypto(crypto)
        val clients = repository(counting)
        val server = OscoreServer(clients)
        val client = OscoreClient(association())
        exchange(client, server)
        val recorded = OscoreClient(association()).protect()
        val context = clients.find(byteArrayOf(0x0a), null)

        suspend fun cost(message: suspend () -> Unit): Int {
            counting.derivations = 0
            message()
            return counting.derivations
        }

        repeat(50) { i ->
            val copy = named(recorded.message, byteArrayOf(i.toByte(), 1))
            assertEquals(1, cost { assertRefused { server.unprotectRequest(copy, peer) } })
        }
        repeat(50) { assertEquals(2, cost { assertNotNull(server.unprotect(recorded).reply()) }) }
        // What names no ID Context can be anybody's, and what names an empty one has no R1.
        val empty = named(recorded.message, "40".hexToBytes())
        assertEquals(0, cost { assertRefused { server.unprotectRequest(empty, peer) } })
        assertEquals(0, cost { assertRefused { server.unprotectRequest(named(recorded.message, ByteArray(0)), peer) } })

        assertEquals(context, clients.find(byteArrayOf(0x0a), null), "the client keeps its context")
        assertEquals(1, exchange(client, server))

        val registration = server.unprotect(client.protect())
        exchange(OscoreClient(association()), server)
        assertEquals(0, cost { assertEquals(false, registration.isCurrent()) }, "an observation of the context before")
    }

    /** How many contexts are derived: each begins with the HMAC of HKDF-Extract over the salt. */
    private inner class CountingCrypto(private val delegate: CryptoBackend) : CryptoBackend by delegate {
        var derivations = 0

        override suspend fun hmac(algorithm: HashAlgorithm, key: ByteArray, data: ByteArray): ByteArray {
            if (key.contentEquals(salt)) derivations++
            return delegate.hmac(algorithm, key, data)
        }
    }

    /** The longest 'kid context' there is, and every first byte: malformed or not, it is refused as any other. */
    @Test
    fun rfc8613Section6_1AnyKidContextIsRefusedOrAnswered() = runTest {
        val server = OscoreServer(repository())
        val recorded = OscoreClient(association()).protect().message
        for (first in 0..255) {
            val copy = named(recorded, byteArrayOf(first.toByte(), 2, 3))
            assertRefused { server.unprotectRequest(copy, peer) }
        }
        assertRefused { server.unprotectRequest(named(recorded, ByteArray(255) { 0x18 }), peer) }

        val longest = ByteArray(253) { it.toByte() }
        val (request, _) = OscoreProtection.protectRequest(context(clientParameters, longest), request())
        assertNotNull(assertNotNull(server.unprotectRequest(named(request, Rederivation.wrap(longest)), peer)).reply())
    }
}
