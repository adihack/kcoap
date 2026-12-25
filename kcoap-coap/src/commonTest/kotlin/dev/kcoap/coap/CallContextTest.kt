package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/** Calls of several messages whose security context is replaced after the first ones, as by a new EDHOC handshake. */
class CallContextTest {
    /**
     * Protects the first [left] requests in one context, and lets another take its place then. Whether what belongs to
     * an earlier request may still go out in the old one, [keepsContext] says; where it does not, [isNamed] false is a
     * layer that does not name its contexts either.
     */
    private class Replaced(var left: Int, keepsContext: Boolean = true, isNamed: Boolean = true) :
        SimpleClientSecurity {
        /** The contexts of the server, which may drop the old one as soon as there is a new one. */
        val kids = mutableSetOf<Byte>(1, 2)
        var isDropped = false

        /** Whether the server drops it before the last request in it arrives. */
        var isDroppedInFlight = false

        private val old = ClientSide(kid = 1, protectsInSameContext = keepsContext)
        private val new = ClientSide(kid = 2)

        init {
            if (!isNamed) for (context in listOf(old, new)) context.scope = null
        }

        override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? {
            if (left <= 0 && isDropped) kids -= 1
            return (if (left > 0) old else new).scope
        }

        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest = (if (left-- > 0) old else new).protectRequest(request, peer, maxMessageSize).also {
            if (left == 0 && isDroppedInFlight) kids -= 1
        }
    }

    private val rfc7959 = QBlockClientConfig()
    private val rfc9177 = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, withMessageSecurity = true)

    /** The answer to [call], from handlers that say who called: with a body of its letter, or with what it sent. */
    private suspend fun TestScope.answerTo(
        security: Replaced,
        qBlock: QBlockClientConfig,
        call: suspend CoapClient.(String) -> CoapResponse,
    ): String {
        val fixture = StackFixture(this)
        val config = CoapServerConfig(
            security = ServerSide(kids = security.kids),
            qBlock = QBlockServerConfig(isEnabled = true, withMessageSecurity = true),
        )
        var runs = 0
        val server = fixture.server(config) {
            resource("who") {
                get { CoapResponse.content("${securityIdentity?.description}".takeLast(1).repeat(SIZE)) }
                fun RequestContext.answer(): CoapResponse {
                    val answer = "${securityIdentity?.description} sent ${payload.size} bytes, run ${++runs}"
                    return CoapResponse(CoapCode.CHANGED, payload = answer.encodeToByteArray())
                }
                post { answer() }
                put { answer() }
            }
            resource("asks") {
                put {
                    if (options.echo.contentEquals(byteArrayOf(7))) {
                        CoapResponse.content("${securityIdentity?.description}")
                    } else {
                        CoapResponse.error(CoapCode.UNAUTHORIZED).withOptions { echo(byteArrayOf(7)) }
                    }
                }
            }
        }
        val client = fixture.client(
            CoapClientConfig {
                this.security = security
                this.qBlock = qBlock
            },
        )
        val response = client.call(fixture.uri(server, "/who"))
        val text = response.payloadAsText()
        return if (response.code == CoapCode.CONTENT) "${text.length} bytes of ${text.toSet()}" else text
    }

    /** The server keeps the first blocks for the identity that sent them (ADR 0008). */
    @Test
    fun rfc7959Section2_5AnUploadEndsInTheContextItBeganIn() = runTest {
        for (qBlock in listOf(rfc7959, rfc9177)) {
            for (isNamed in listOf(true, false)) {
                val answer = answerTo(Replaced(2, isNamed = isNamed), qBlock) { post(it, ByteArray(SIZE)) }
                assertEquals("kid 1 sent $SIZE bytes, run 1", answer)
            }
        }
    }

    /** What two identities see never becomes one body. */
    @Test
    fun rfc7959Section2_4ADownloadEndsInTheContextItBeganIn() = runTest {
        for (qBlock in listOf(rfc7959, rfc9177)) {
            assertEquals("$SIZE bytes of [1]", answerTo(Replaced(2), qBlock) { get(it) })
        }
    }

    /** Nothing of the call went out yet, so it is in the context that its first block goes out in. */
    @Test
    fun aQBlockUploadIsNotInTheContextOfItsProbe() = runTest {
        val probing = QBlockClientConfig(QBlockMode.PROBE, withMessageSecurity = true)
        val answer = answerTo(Replaced(1, keepsContext = false), probing) { post(it, ByteArray(SIZE)) }
        assertEquals("kid 2 sent $SIZE bytes, run 1", answer)
    }

    /** The server has only the first blocks then, so nothing was processed, and a POST may begin again as well. */
    @Test
    fun aCallBeginsAgainOnceWhereItsContextCannotBeUsedAnyMore() = runTest {
        val upload = answerTo(Replaced(2, keepsContext = false), rfc7959) { post(it, ByteArray(SIZE)) }
        assertEquals("kid 2 sent $SIZE bytes, run 1", upload)
        assertEquals("$SIZE bytes of [2]", answerTo(Replaced(2, keepsContext = false), rfc7959) { get(it) })
    }

    /** A server takes an Echo value back only in the context it gave it in (RFC 9175 §2.3), where the call goes on. */
    @Test
    fun rfc9175Section2_3AnEchoGoesBackInTheContextItCameIn() = runTest {
        for (qBlock in listOf(rfc7959, rfc9177)) {
            for ((size, requests) in listOf(1 to 1, SIZE to BLOCKS)) {
                val answer = answerTo(Replaced(requests), qBlock) { put(it.replace("/who", "/asks"), ByteArray(size)) }
                assertEquals("5 bytes of [k, i, d,  , 1]", answer, "$size bytes, ${qBlock.mode}")
            }
        }
    }

    private fun droppedAfter(requests: Int): Replaced = Replaced(requests).apply { isDropped = true }

    /** Then the server says so without protection, as anybody could: only what is safe to do twice is done again. */
    @Test
    fun aCallBeginsAgainWhereTheServerForgotItsContext() = runTest {
        assertEquals("$SIZE bytes of [2]", answerTo(droppedAfter(2), rfc7959) { get(it) })
        val anew = "kid 2 sent $SIZE bytes, run 1"
        for (blocks in listOf(2, BLOCKS - 1)) {
            assertEquals(anew, answerTo(droppedAfter(blocks), rfc7959) { put(it, ByteArray(SIZE)) }, "$blocks blocks")
        }
        assertEquals(anew, answerTo(droppedAfter(2), rfc7959) { post(it, ByteArray(SIZE)) })
    }

    private fun droppedBefore(request: Int): Replaced = Replaced(request).apply { isDroppedInFlight = true }

    /** An upload that the handler had begin again for an Echo value does so once more in the new context, for its value. */
    @Test
    fun rfc9175Section2_3AnUploadBegunAgainAnswersAnEchoOfTheNewContext() = runTest {
        // All blocks, the last one with the value, and then two of the second time.
        val answer = answerTo(droppedBefore(BLOCKS + 3), rfc7959) { put(it.replace("/who", "/asks"), ByteArray(SIZE)) }
        assertEquals("5 bytes of [k, i, d,  , 2]", answer)
    }

    /** The usual order of events, since a call nearly always waits for an answer. */
    @Test
    fun aCallBeginsAgainWhereItsContextIsReplacedWhileARequestIsOnItsWay() = runTest {
        assertEquals("$SIZE bytes of [2]", answerTo(droppedBefore(2), rfc7959) { get(it) })
        val anew = "kid 2 sent $SIZE bytes, run 1"
        for (block in listOf(1, 2, BLOCKS)) {
            assertEquals(anew, answerTo(droppedBefore(block), rfc7959) { put(it, ByteArray(SIZE)) }, "block $block")
        }
        assertEquals(anew, answerTo(droppedBefore(BLOCKS - 1), rfc7959) { post(it, ByteArray(SIZE)) })
        val failure = assertFailsWith<CoapException> {
            answerTo(droppedBefore(BLOCKS), rfc7959) { post(it, ByteArray(SIZE)) }
        }
        assertEquals(CoapException.Reason.UNVERIFIED_RESPONSE, failure.reason)
    }

    /** With its last block a POST may have been processed, whoever says that it was not. */
    @Test
    fun aPostWhoseLastBlockWasSentDoesNotBeginAgain() = runTest {
        val failure = assertFailsWith<CoapException> {
            answerTo(droppedAfter(BLOCKS - 1), rfc7959) { post(it, ByteArray(SIZE)) }
        }
        assertEquals(CoapException.Reason.UNVERIFIED_RESPONSE, failure.reason)
    }

    /** A 2.xx without "more" says that the server applied that block by itself, so it would do so once more. */
    @Test
    fun rfc7959Section2_3APostWhoseBlocksAreAppliedOneByOneDoesNotBeginAgain() = runTest {
        val replaced = listOf(
            Replaced(2, keepsContext = false) to CoapException.Reason.SECURITY,
            droppedAfter(2) to CoapException.Reason.UNVERIFIED_RESPONSE,
        )
        for ((security, reason) in replaced) {
            val fixture = StackFixture(this)
            val transport = fixture.transport()
            val applied = mutableListOf<Long>()
            fixture.scripted(transport) { request ->
                if (request.options.oscore?.single() !in security.kids) {
                    return@scripted CoapMessage.response(request, CoapCode.UNAUTHORIZED)
                }
                val inner = Toy.open(request)
                val block = checkNotNull(inner.options.block1)
                applied += block.number
                val answer = CoapMessage.response(inner, CoapCode.CHANGED) {
                    options { block1(BlockOption(block.number, false, block.sizeExponent)) }
                }
                Toy.seal(answer, CoapCode.CHANGED, ByteArray(0))
            }
            val client = fixture.client(CoapClientConfig { this.security = security })

            val failure = assertFailsWith<CoapException> { client.post(transport.uri(), ByteArray(SIZE)) }
            assertEquals(reason, failure.reason)
            assertEquals(listOf(0L, 1L), applied)
        }
    }

    /** With Q-Block the call fails, and says why. */
    @Test
    fun aQBlockUploadFailsWhereItsContextCannotBeUsedAnyMore() = runTest {
        val failure = assertFailsWith<CoapException> {
            answerTo(Replaced(2, keepsContext = false), rfc9177) { post(it, ByteArray(SIZE)) }
        }
        assertEquals(CoapException.Reason.SECURITY, failure.reason)
    }

    /**
     * Protects each request in a context of its own, which it names only once it did, as when it is replaced at just
     * that moment. The first one's cannot be used again: its store fails.
     */
    private class Failing : SimpleClientSecurity {
        private val contexts = mutableListOf(ClientSide())

        /** How many of the later requests it was told the end of. */
        var ended = 0

        override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? = contexts.last().scope

        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest {
            val isFirst = contexts.first().protects == 0
            if (!isFirst) contexts += ClientSide()
            val protected = contexts.last().protectRequest(request, peer, maxMessageSize)
            return object : ProtectedRequest by protected {
                override suspend fun protectInSameContext(
                    request: CoapMessage,
                    maxMessageSize: Int,
                ): ProtectedRequest? = error("The store is gone")

                override suspend fun onExchangeEnded() {
                    if (!isFirst) ended++
                }
            }
        }
    }

    /** The layer may hold up others until then, as after EDHOC, where the first request carries message_3. */
    @Test
    fun aRequestThatIsNotSentInTheNewContextEndsAlsoWhenTheOldOneFails() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(CoapServerConfig(security = ServerSide())) {
            resource("large") { get { CoapResponse.content("a".repeat(SIZE)) } }
        }
        val security = Failing()
        val client = fixture.client(CoapClientConfig { this.security = security })

        val failure = assertFailsWith<CoapException> { client.get(fixture.uri(server, "/large")) }
        assertEquals(CoapException.Reason.SECURITY, failure.reason)
        assertEquals(1, security.ended)
    }

    private companion object {
        const val SIZE = 5000
        const val BLOCKS = 5
    }
}
