package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.RawPeer
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout

/**
 * What the stack tells a client's message security beyond the messages: how large one may be, that the exchange of a
 * request ended, whatever ended it, and that a Q-Block body is about to go out.
 */
class SecurityHooksTest {
    /** Leaves messages as they are and records the hooks; [onProtect] runs before a request counts as protected. */
    private class Recording(private val onProtect: suspend () -> Unit = {}) : SimpleClientSecurity {
        val limits = mutableListOf<Int>()
        val prepared = mutableListOf<String>()
        val ended = mutableListOf<String>()
        var onPrepare: suspend () -> Unit = {}

        /** What it says once a body has its slot; true when it is empty. */
        val isStillReady = ArrayDeque<Boolean>()
        var failure: Exception? = null

        override suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean): Boolean {
            if (!mayWait) return isStillReady.removeFirstOrNull() ?: true
            onPrepare()
            prepared += request.options.path
            return true
        }

        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest {
            limits += maxMessageSize
            onProtect()
            return object : ProtectedRequest {
                override val message = request

                override suspend fun unprotectResponse(response: CoapMessage) = ResponseVerification.Verified(response)

                override suspend fun protectInSameContext(request: CoapMessage, maxMessageSize: Int) = null

                override suspend fun onExchangeEnded() {
                    ended += request.options.path
                    failure?.let { throw it }
                }
            }
        }
    }

    @Test
    fun theLayerIsToldTheLimitOfTheLinkAndTheEndOfEveryExchange() = runTest {
        val fixture = StackFixture(this)
        val security = Recording()
        val server = fixture.server { resource("hello") { get { CoapResponse.content("Hello") } } }
        val silent = RawPeer(fixture.transport())
        val config = CoapClientConfig { this.security = security; requestTimeout = 30.seconds }
        val client = fixture.client(config)
        val base = fixture.uri(server)

        assertEquals("Hello", client.get("$base/hello").payloadAsText())
        assertEquals(listOf(1152), security.limits)
        assertEquals(listOf("/hello"), security.ended, "answered")

        val lost = assertFailsWith<CoapException> { client.get("coap://127.0.0.1:${silent.address.port}/lost") }
        assertEquals(CoapException.Reason.RESPONSE_TIMEOUT, lost.reason)
        assertEquals("/lost", security.ended.last(), "timed out")

        val cancelled = launch { client.get("coap://127.0.0.1:${silent.address.port}/cancelled") }
        delay(1.seconds)
        cancelled.cancelAndJoin()
        assertEquals("/cancelled", security.ended.last(), "cancelled")

        val big = CoapRequest(CoapCode.GET, CoapUri.parse("$base/big?${"q".repeat(200)}" + "&${"q".repeat(200)}".repeat(9)))
        assertFailsWith<CoapException> { client.request(big) }
        assertEquals("/big", security.ended.last(), "never sent")
        assertEquals(4, security.ended.size, "once each")
        client.close()
    }

    /** The end of the exchange is not the caller's business: a layer that fails on it is logged. */
    @Test
    fun aLayerThatFailsAtTheEndDoesNotCostTheResponse() = runTest {
        val fixture = StackFixture(this)
        val security = Recording().apply { failure = IllegalStateException("broken") }
        val server = fixture.server { resource("hello") { get { CoapResponse.content("Hello") } } }
        val client = fixture.client(CoapClientConfig { this.security = security })
        assertEquals("Hello", client.get("${fixture.uri(server)}/hello").payloadAsText())
        assertEquals(listOf("/hello"), security.ended)
        client.close()
    }

    /** A layer cancelled while it protects has no request to end. */
    @Test
    fun aRequestCancelledWhileItIsProtectedIsNotReported() = runTest {
        val fixture = StackFixture(this)
        val security = Recording { awaitCancellation() }
        val client = fixture.client(CoapClientConfig { this.security = security })
        val request = launch { client.get("coap://127.0.0.1:1/x") }
        delay(1.seconds)
        request.cancelAndJoin()
        assertTrue(security.ended.isEmpty())
        client.close()
    }

    /** A client with Q-Block and [security] for a server with `/r` and the observable `/clock` of 15 blocks. */
    private class QBlockSetup(val fixture: StackFixture, val client: CoapClient, val base: String, val clock: Clock)

    private class Clock : ObservableResource("clock") {
        override val notificationType: CoapMessageType get() = CoapMessageType.NON
        override suspend fun handleGet(context: RequestContext): CoapResponse =
            CoapResponse.content(ByteArray(15 * BLOCK))
    }

    private suspend fun TestScope.withQBlock(security: Recording): QBlockSetup {
        val fixture = StackFixture(this)
        fixture.network.conditions = LinkConditions(latency = 100.milliseconds)
        val clock = Clock()
        val enabled = QBlockServerConfig(isEnabled = true)
        val server = fixture.server(CoapServerConfig(qBlock = enabled, amplification = AmplificationPolicy.OFF)) {
            add(clock)
            resource("keys") { get { CoapResponse.content("key") } }
            resource("r") {
                get { CoapResponse.content("answer") }
                put { CoapResponse.changed() }
            }
        }
        val client = fixture.client(
            CoapClientConfig {
                this.security = security
                requestTimeout = 5.seconds
                preferredBlockSize = BLOCK
                qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, withMessageSecurity = true)
            },
        )
        return QBlockSetup(fixture, client, fixture.uri(server), clock)
    }

    /** RFC 9177 §7.1, §7.2: a Confirmable request of one message holds no slot, and nothing can overtake it. */
    @Test
    fun theLayerPreparesEveryBodyThatHoldsTheSlotOrHasSeveralBlocks() = runTest {
        val security = Recording()
        val setup = withQBlock(security)
        val several = ByteArray(3 * BLOCK)

        setup.client.get("${setup.base}/r?confirmable")
        setup.client.put("${setup.base}/r", ByteArray(BLOCK))
        assertTrue(security.prepared.isEmpty())

        setup.client.put("${setup.base}/r", several)
        setup.client.put("${setup.base}/r", several) { nonConfirmable() }
        setup.client.put("${setup.base}/r", ByteArray(BLOCK)) { nonConfirmable() }
        setup.client.get("${setup.base}/r") { nonConfirmable() }
        assertEquals(List(4) { "/r" }, security.prepared, "once each")
        setup.client.close()
    }

    /** RFC 9177 §7.2: the requests for more blocks of a notification take the slot again, which was given back. */
    @Test
    fun theLayerPreparesTheRequestsForANotificationBody() = runTest {
        val security = Recording()
        val setup = withQBlock(security)
        val sizes = mutableListOf<Int>()
        val notifications = setup.client.observe("${setup.base}/clock") { nonConfirmable() }
        val observation = launch { notifications.collect { sizes += it.payload.size } }
        delay(2.seconds)
        assertEquals(listOf("/clock"), security.prepared, "the registration")

        setup.clock.notifyObservers()
        delay(2.seconds)

        assertEquals(List(2) { 15 * BLOCK }, sizes)
        assertEquals(List(2) { "/clock" }, security.prepared)
        observation.cancelAndJoin()
        setup.client.close()
    }

    /** What the layer sends before a body needs the peer's one slot, and has its own time. */
    @Test
    fun aLayerThatSendsARequestBeforeABodyFindsTheSlotFree() = runTest {
        val security = Recording()
        val setup = withQBlock(security)
        security.onPrepare = {
            security.onPrepare = {}
            repeat(3) { setup.client.get("${setup.base}/keys") }
        }
        setup.fixture.network.conditions = LinkConditions(latency = 1.seconds)
        val response = setup.client.put("${setup.base}/r", ByteArray(3 * BLOCK)) { nonConfirmable() }
        assertEquals(CoapCode.CHANGED, response.code)
        assertEquals(8.seconds, setup.fixture.now, "four round trips, longer than the timeout of one request")
        setup.client.close()
    }

    /** A new handshake may end while the body waits for its slot, and needs that slot for its own request then. */
    @Test
    fun aBodyWhoseServerIsNotReadyAnyMoreGivesTheSlotBackAndIsPreparedAgain() = runTest {
        for (confirmable in listOf(false, true)) {
            val security = Recording()
            val setup = withQBlock(security)
            security.isStillReady += listOf(false, false, true)
            security.onPrepare = {
                assertEquals(0, setup.client.endpoint.leaseCount())
                withTimeout(1.seconds) { setup.client.get("${setup.base}/keys") }
            }

            val response = setup.client.put("${setup.base}/r", ByteArray(3 * BLOCK)) {
                if (!confirmable) nonConfirmable()
            }

            assertEquals(CoapCode.CHANGED, response.code)
            assertEquals(List(3) { "/r" }, security.prepared)
            assertEquals(0, setup.client.endpoint.leaseCount())
            setup.client.close()
        }
    }

    /**
     * A layer that cannot get the server ready for messages that do not wait for each other gets the ones of RFC 7959,
     * which do. It decides on each of them, so a request that it does not protect is not sent (ADR 0008).
     */
    @Test
    fun aLayerThatRefusesABodyIsAskedForEveryBlockOfRfc7959() = runTest {
        val refusal = MessageSecurityException("No context")
        var isProtecting = true
        val security = Recording { if (!isProtecting) throw refusal }
        security.onPrepare = { throw refusal }
        val setup = withQBlock(security)
        for (confirmable in listOf(true, false)) {
            val response = setup.client.put("${setup.base}/r", ByteArray(3 * BLOCK)) {
                if (!confirmable) nonConfirmable()
            }
            assertEquals(CoapCode.CHANGED, response.code)
        }
        assertEquals(6, security.limits.size)
        assertEquals(emptyList(), security.prepared)
        assertEquals(0, setup.client.endpoint.leaseCount())

        isProtecting = false
        val sent = setup.fixture.traffic.size
        val failure = assertFailsWith<CoapException> { setup.client.put("${setup.base}/r", ByteArray(3 * BLOCK)) }
        assertEquals(CoapException.Reason.SECURITY, failure.reason)
        assertEquals(sent, setup.fixture.traffic.size)
        setup.client.close()
    }

    /** kcoap registers an observation in several blocks with Q-Block only, so there is nothing to fall back to. */
    @Test
    fun aRegistrationInBlocksEndsWhenTheLayerRefusesIt() = runTest {
        val refusal = MessageSecurityException("No context")
        val security = Recording()
        security.onPrepare = { throw refusal }
        val setup = withQBlock(security)
        val request = CoapRequest.Builder(CoapCode.FETCH, CoapUri.parse("${setup.base}/clock")).apply {
            payload = ByteArray(3 * BLOCK)
            contentFormat(ContentFormat.OCTET_STREAM)
        }.build()

        val failure = assertFailsWith<CoapException> { setup.client.observe(request).first() }

        assertEquals(CoapException.Reason.SECURITY, failure.reason)
        assertEquals(refusal.message, failure.cause?.message)
        assertTrue(setup.fixture.traffic.isEmpty())
        setup.client.close()
    }

    @Test
    fun aLayerThatFailsOrHangsBeforeABodyEndsTheCallAndSendsNothing() = runTest {
        val security = Recording()
        val setup = withQBlock(security)
        for ((onPrepare, reason) in listOf<Pair<suspend () -> Unit, CoapException.Reason>>(
            suspend { throw CoapException("No answer", CoapException.Reason.RESPONSE_TIMEOUT) } to
                CoapException.Reason.SECURITY,
            suspend { withTimeout(1.seconds) { awaitCancellation() } } to CoapException.Reason.SECURITY,
            suspend { awaitCancellation() } to CoapException.Reason.RESPONSE_TIMEOUT,
        )) {
            security.onPrepare = onPrepare
            val failure = assertFailsWith<CoapException> {
                setup.client.put("${setup.base}/r", ByteArray(3 * BLOCK)) { nonConfirmable() }
            }
            assertEquals(reason, failure.reason, failure.message)
        }
        assertEquals(6.seconds, setup.fixture.now, "the request timeout ends a layer that hangs")
        assertTrue(setup.fixture.traffic.isEmpty())
        assertEquals(0, setup.client.endpoint.leaseCount())

        security.onPrepare = {}
        assertEquals("answer", setup.client.get("${setup.base}/r") { nonConfirmable() }.payloadAsText())
        setup.client.close()
    }

    private companion object {
        const val BLOCK = 64
    }
}
