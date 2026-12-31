package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.ConnectionIdentifier
import dev.kcoap.edhoc.ConnectionIdentifierProvider
import dev.kcoap.edhoc.CredentialResolver
import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocException
import dev.kcoap.edhoc.EdhocPeerErrorException
import dev.kcoap.edhoc.oscore.EdhocStack.Companion.edhocStack
import dev.kcoap.oscore.SequenceNumberStore
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlin.coroutines.cancellation.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * The Initiator tells the Responder when message_2 or message_4 fails (RFC 9528 §5.3.3, §5.5.3), so that the server
 * frees the session at once instead of holding it for 93 s, and never at the cost of its own failure.
 */
class InitiatorErrorsTest {
    private val crypto = InstantCrypto(DefaultCryptoBackend())
    private val peer = Endpoint.Udp("192.0.2.7", 5683)
    private val server = CoapUri.parse("coap://192.0.2.1")

    /** An EDHOC server without CoAP, [requests] to it, and [answer] in front of it. */
    private inner class Setup(val peers: Peers, sendMessage4: Boolean = false, serverCrypto: CryptoBackend = crypto) {
        val contexts = CountingContexts()
        val edhoc = EdhocServer(peers.responderConfig(), serverCrypto, contexts, sendMessage4)
        val requests = mutableListOf<EdhocOverCoap.ServerRequest>()
        var answer: suspend (Int, suspend () -> CoapResponse) -> CoapResponse = { _, handle -> handle() }

        suspend fun exchange(request: CoapRequest): CoapResponse {
            requests += EdhocOverCoap.parseRequest(request.payload)
            return answer(requests.size) { edhoc.handle(request.payload, peer, null) }
        }

        fun client(
            resolver: CredentialResolver? = null,
            identifiers: ConnectionIdentifierProvider = ConnectionIdentifierProvider.Random,
            store: SequenceNumberStore? = null,
        ): EdhocClientHandshake {
            val config = if (resolver == null) {
                peers.initiatorConfig(connectionIdentifiers = identifiers)
            } else {
                peers.initiatorConfig(connectionIdentifiers = identifiers, credentialResolver = resolver)
            }
            return EdhocClientHandshake(config, crypto, server, sequenceStore = store, exchange = ::exchange)
        }

        /** The last request as the error message it is to be. */
        fun lastError(): EdhocError = EdhocError.decode(assertIs<EdhocOverCoap.ServerRequest.Continuation>(requests.last()).message)
    }

    private val trustsNobody = CredentialResolver { emptyList() }

    /** A client with a wrong trust anchor that keeps trying does not use up the server's places for its address. */
    @Test
    fun aClientThatRejectsMessage2FreesTheServersSessionEachTime() = runTest {
        val stack = edhocStack(crypto)
        val config = stack.peers.initiatorConfig(credentialResolver = trustsNobody)
        repeat(20) { attempt ->
            val failure = assertFailsWith<EdhocException> { stack.handshake(config).run() }
            assertEquals(EdhocError.UNKNOWN_CREDENTIAL_REFERENCED, failure.errorCode, "attempt $attempt")
            assertEquals(0, stack.edhoc.pendingSessions())
        }
        assertEquals(0, stack.contexts.added)
        stack.close()
    }

    @Test
    fun theErrorNamesWhatFailed() = runTest {
        val setup = Setup(Peers.create(crypto))
        assertFailsWith<EdhocException> { setup.client(trustsNobody).run() }
        assertEquals(EdhocError.UNKNOWN_CREDENTIAL_REFERENCED, setup.lastError().code)

        // Signature_or_MAC_2 does not verify: the peer learns no more than that.
        setup.answer = { _, handle ->
            val response = handle()
            if (response.payloadSize == 0) response else EdhocOverCoap.messageResponse(response.payload.also { it[it.size - 1] = (it.last() + 1).toByte() })
        }
        assertFailsWith<EdhocException> { setup.client().run() }
        assertEquals("Authentication failed", setup.lastError().diagnostic)
        assertEquals(0, setup.edhoc.pendingSessions())
    }

    /**
     * RFC 9668 §4.1.3: a C_R equal to C_I is refused at message_2, before the server has a context. A kcoap server
     * never chooses one, so the test turns its C_R 06 into C_I 05: one byte, the first of CIPHERTEXT_2.
     */
    @Test
    fun aCrEqualToCiIsRefusedBeforeMessage3() = runTest {
        val alwaysSix = object : CryptoBackend by crypto {
            override suspend fun randomBytes(size: Int): ByteArray = if (size == 1) byteArrayOf(6) else crypto.randomBytes(size)
        }
        val setup = Setup(Peers.create(crypto), serverCrypto = alwaysSix)
        setup.answer = { count, handle ->
            val response = handle()
            if (count == 1) EdhocOverCoap.messageResponse(response.payload.also { it[34] = (it[34].toInt() xor 6 xor 5).toByte() }) else response
        }
        val identifiers = ConnectionIdentifierProvider.fixed(ConnectionIdentifier.ofInt(5))
        val failure = assertFailsWith<EdhocException> { setup.client(identifiers = identifiers).run() }
        assertEquals("C_R must differ from C_I", failure.message)
        assertEquals(failure.error, setup.lastError())
        assertEquals(2, setup.requests.size, "message_1 and the error, no message_3")
        assertEquals(0, setup.contexts.added)
    }

    /** RFC 9528 §5.5.3: message_4 that does not decrypt is answered too; kcoap's server has no session left then. */
    @Test
    fun aFailedMessage4IsReported() = runTest {
        val setup = Setup(Peers.create(crypto), sendMessage4 = true)
        setup.answer = { count, handle ->
            val response = handle()
            if (count == 2) EdhocOverCoap.messageResponse(response.payload.also { it[it.size - 1] = (it.last() + 1).toByte() }) else response
        }
        val failure = assertFailsWith<EdhocException> { setup.client().run(expectMessage4 = true) }
        assertEquals(3, setup.requests.size)
        assertEquals(failure.error, setup.lastError())
    }

    /** The context is derived before message_3 is out, so the server still waits for one. */
    @Test
    fun aContextThatCannotBeDerivedForTheCombinedRequestIsReported() = runTest {
        val setup = Setup(Peers.create(crypto))
        val broken = object : SequenceNumberStore {
            override suspend fun load(contextName: String): Long? = throw IllegalStateException("No space left on device")
            override suspend fun store(contextName: String, limit: Long) = Unit
        }
        assertFailsWith<EdhocException> { setup.client(store = broken).runCombined() }
        assertEquals("OSCORE context not derived", setup.lastError().diagnostic)
        assertEquals(0, setup.edhoc.pendingSessions())
    }

    /** What becomes of the error message is not the caller's business: its handshake failed for another reason. */
    @Test
    fun theRunFailsWithItsOwnExceptionWhateverBecomesOfTheErrorMessage() = runTest {
        val setup = Setup(Peers.create(crypto))
        setup.answer = { count, handle ->
            if (count == 1) handle() else throw CoapException("No answer", CoapException.Reason.RESPONSE_TIMEOUT)
        }
        assertEquals(EdhocError.UNKNOWN_CREDENTIAL_REFERENCED, assertFailsWith<EdhocException> { setup.client(trustsNobody).run() }.errorCode)

        setup.requests.clear()
        setup.answer = { count, handle -> if (count == 1) handle() else awaitCancellation() }
        assertEquals(EdhocError.UNKNOWN_CREDENTIAL_REFERENCED, assertFailsWith<EdhocException> { setup.client(trustsNobody).run() }.errorCode)
        assertEquals(5_000, currentTime, "it waits this long for a server that is silent")
    }

    @Test
    fun aCallerCancelledWhileTheErrorIsSentIsCancelled() = runTest {
        val setup = Setup(Peers.create(crypto))
        setup.answer = { count, handle -> if (count == 1) handle() else awaitCancellation() }
        var failure: Throwable? = null
        val run = launch {
            try {
                setup.client(trustsNobody).run()
            } catch (e: Throwable) {
                failure = e
            }
        }
        while (setup.requests.size < 2) delay(1)
        run.cancelAndJoin()
        assertIs<CancellationException>(failure)
        assertTrue(currentTime < 5_000)
    }

    /**
     * RFC 9528 Appendix A.2.3: a 5.00 says that the server failed, and other codes that it was busy or not reached. The
     * same handshake may succeed later, which it does not after a refusal, whatever message was answered so.
     */
    @Test
    fun rfc9528AppendixA_2_3AFailureOfTheServerIsToldFromARefusal() = runTest {
        fun edhoc(error: EdhocError, isServerError: Boolean) =
            EdhocOverCoap.errorResponse(error.encode(), isServerError)

        val busy = EdhocError.unspecified("Too many pending EDHOC sessions")
        val format = OptionSet.build { contentFormat(ContentFormat.EDHOC_CBOR_SEQ) }
        val unreadable = CoapResponse(CoapCode.INTERNAL_SERVER_ERROR, format, byteArrayOf(1))
        val answers = listOf(
            edhoc(busy, isServerError = true) to true,
            edhoc(busy, isServerError = false) to false,
            edhoc(EdhocError.unknownCredentialReferenced(), isServerError = true) to false,
            edhoc(EdhocError.wrongSelectedCipherSuite(listOf(99)), isServerError = true) to false,
            unreadable to false,
        ) + listOf(
            CoapCode.REQUEST_ENTITY_INCOMPLETE, CoapCode.TOO_MANY_REQUESTS, CoapCode.INTERNAL_SERVER_ERROR,
            CoapCode.BAD_GATEWAY, CoapCode.SERVICE_UNAVAILABLE, CoapCode.GATEWAY_TIMEOUT,
        ).map { CoapResponse.error(it) to true } + listOf(
            CoapCode.NOT_FOUND, CoapCode.UNAUTHORIZED, CoapCode.PROXYING_NOT_SUPPORTED, CoapCode.CONTENT,
        ).map { CoapResponse(it) to false }
        for ((answer, isTransient) in answers) {
            for (message in listOf(1, 2)) {
                val setup = Setup(Peers.create(crypto))
                setup.answer = { count, handle -> if (count == message) answer else handle() }
                val failure = assertFailsWith<EdhocException> { setup.client().run() }
                assertEquals(isTransient, failure.isTransient, "${answer.code} to request $message: $failure")
            }
        }
        assertFalse(EdhocTransferException("Cipher suite negotiation did not converge").isTransient)
        assertFalse(EdhocException(EdhocError.unspecified("Authentication failed")).isTransient)
    }

    /** RFC 9528 §6: an error message is never answered with another; and a cancelled run sends nothing more. */
    @Test
    fun nothingIsSentInReplyToAnErrorNorAfterCancellation() = runTest {
        val setup = Setup(Peers.create(crypto))
        setup.answer = { count, handle ->
            if (count == 1) handle() else EdhocOverCoap.errorResponse(EdhocError.unspecified("no").encode())
        }
        assertFailsWith<EdhocPeerErrorException> { setup.client().run() }
        assertEquals(2, setup.requests.size, "message_1 and message_3")

        setup.requests.clear()
        setup.answer = { count, handle -> if (count == 1) handle() else awaitCancellation() }
        val run = launch { setup.client().run() }
        while (setup.requests.size < 2) delay(1)
        run.cancelAndJoin()
        runCurrent()
        assertEquals(2, setup.requests.size, "message_1 and message_3")
    }
}
