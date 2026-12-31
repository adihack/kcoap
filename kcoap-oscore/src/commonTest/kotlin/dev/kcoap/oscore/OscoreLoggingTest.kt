package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEventListener
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogRecord
import dev.kcoap.log.LogSink
import dev.kcoap.log.LogTags
import dev.kcoap.log.LoggerFactory
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * What a client and a server with OSCORE log at TRACE, everything there is. The path, the query and the payload of a
 * protected request are encrypted on the wire (RFC 8613 §4.1), so no record repeats them, and what an attacker sends
 * stays at DEBUG (docs/logging.md).
 */
class OscoreLoggingTest {
    private val crypto = InstantCrypto(DefaultCryptoBackend())
    private val secret = "0102030405060708090a0b0c0d0e0f10".hexToBytes()
    private val clientParameters = SecurityContextParameters(secret, senderId = byteArrayOf(0x0a), recipientId = byteArrayOf(0x0b))
    private val serverParameters = SecurityContextParameters(secret, senderId = byteArrayOf(0x0b), recipientId = byteArrayOf(0x0a))

    private val records = mutableListOf<LogRecord>()
    private val loggers = LoggerFactory(LogConfig.build { level = LogLevel.TRACE; sink = LogSink { records += it } })

    /** What the wire hides, and the key; none of it may be in a record. */
    private val hidden = listOf(PATH, QUERY, REQUEST_BODY, RESPONSE_BODY).flatMap { listOf(it, it.encodeToByteArray().toHex()) } + secret.toHex()

    private fun LogRecord.shows(text: String): Boolean =
        text in message || fields.values.any { text in it } || error?.stackTraceToString()?.contains(text) == true

    /** The records that show something the wire hides. */
    private fun leaks(): List<LogRecord> = records.filter { record -> hidden.any { record.shows(it) } }

    /** The records above DEBUG, but for the endpoints' own lifecycle at INFO. */
    private fun loud(): List<LogRecord> =
        records.filter { it.level >= LogLevel.WARN || it.level == LogLevel.INFO && it.tag.startsWith(LogTags.OSCORE) }

    private class Lock : ObservableResource(PATH) {
        override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content(RESPONSE_BODY)

        override suspend fun handlePut(context: RequestContext): CoapResponse = CoapResponse.changed()

        override suspend fun handleDelete(context: RequestContext): CoapResponse = error("the lock is stuck")
    }

    private inner class Setup(
        val network: InMemoryNetwork,
        val transport: InMemoryTransport,
        val scope: TestScope,
        val lock: Lock,
        val events: List<EndpointEvent>,
    ) {
        val uri = CoapUri.parse("coap://127.0.0.1:${transport.localEndpoint.port}/$PATH?$QUERY")

        /** The datagrams the client sent. */
        val sent = mutableListOf<CoapMessage>()

        suspend fun client(security: ClientMessageSecurity?, qBlock: QBlockClientConfig = QBlockClientConfig()): CoapClient {
            val recorder = object : MessageInterceptor {
                override fun onSend(to: Endpoint, message: CoapMessage): CoapMessage = message.also { sent += it }
            }
            val config = CoapEndpointConfig {
                timeSource = scope.testScheduler.timeSource
                random = Random(2)
                loggerFactory = loggers
                interceptors = listOf(recorder)
            }
            val endpoint = CoapEndpoint(network.attach(), scope.backgroundScope, config)
            return CoapClient(endpoint, CoapClientConfig { this.security = security; this.qBlock = qBlock })
        }

        suspend fun protectedClient(qBlock: QBlockClientConfig = QBlockClientConfig()): CoapClient =
            client(OscoreClient(ephemeralContext(clientParameters, crypto), loggers), qBlock)
    }

    private suspend fun TestScope.setup(
        isRestarted: Boolean = false,
        repository: SecurityContextRepository? = null,
        policy: AccessPolicy = AccessPolicy.MessageSecurityRequired,
        onServerSend: (CoapMessage) -> CoapMessage = { it },
        decorate: (ServerMessageSecurity) -> ServerMessageSecurity = { it },
    ): Setup {
        val network = InMemoryNetwork(backgroundScope, Random(1))
        val transport = network.attach()
        val events = mutableListOf<EndpointEvent>()
        val config = CoapEndpointConfig {
            timeSource = testScheduler.timeSource
            random = Random(1)
            loggerFactory = loggers
            eventListener = EndpointEventListener { events += it }
            interceptors = listOf(object : MessageInterceptor {
                override fun onSend(to: Endpoint, message: CoapMessage): CoapMessage = onServerSend(message)
            })
        }
        val context = if (isRestarted) restoredContext(serverParameters, crypto) else ephemeralContext(serverParameters, crypto)
        val contexts = repository ?: InMemoryContextRepository().apply { add(context) }
        val lock = Lock()
        CoapServer(CoapEndpoint(transport, backgroundScope, config), CoapServerConfig(security = decorate(OscoreServer(contexts, loggers)))) {
            access = policy
            add(lock)
        }
        return Setup(network, transport, this, lock, events)
    }

    /** [ServerMessageSecurity] whose responses cannot be protected. */
    private fun failing(security: ServerMessageSecurity) = object : ServerMessageSecurity {
        override suspend fun unprotectRequest(request: CoapMessage, peer: Endpoint): UnprotectedRequest? {
            val unprotected = security.unprotectRequest(request, peer) ?: return null
            return object : UnprotectedRequest by unprotected {
                override suspend fun protectResponse(response: CoapMessage): CoapMessage = error("no sequence number")
            }
        }
    }

    @Test
    fun rfc8613Section4_1ProtectedExchangesAreLoggedWithoutWhatTheWireHides() = runTest {
        val setup = setup()
        val client = setup.protectedClient()

        assertEquals(RESPONSE_BODY, client.get(setup.uri).payloadAsText())
        assertEquals(CoapCode.CHANGED, client.request(CoapRequest(CoapCode.PUT, setup.uri, payload = REQUEST_BODY.encodeToByteArray())).code)
        val notifications = mutableListOf<CoapResponse>()
        val observer = backgroundScope.launch { client.observe(setup.uri).take(2).toList(notifications) }
        delay(1.seconds)
        setup.lock.notifyObservers()
        delay(1.seconds)
        assertTrue(observer.isCompleted, "$notifications")

        assertEquals(emptyList(), leaks())
        val tags = records.map { it.tag }.toSet()
        assertTrue(tags.containsAll(listOf(LogTags.COAP_CLIENT, LogTags.COAP_EXCHANGE, LogTags.COAP_SERVER)), "$tags")
        assertTrue(tags.containsAll(listOf("${LogTags.OSCORE}.client", "${LogTags.OSCORE}.server")), "$tags")
    }

    @Test
    fun aQBlockClientLogsNoProtectedPathEither() = runTest {
        for (withMessageSecurity in listOf(true, false)) {
            val setup = setup()
            val qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, withMessageSecurity = withMessageSecurity)
            assertEquals(RESPONSE_BODY, setup.protectedClient(qBlock).get(setup.uri).payloadAsText())
        }

        assertTrue(records.any { it.message.startsWith("RFC 7959 for 0.01 GET") }, "$records")
        assertEquals(emptyList(), leaks())
    }

    /** The control of the tests above: in clear, the path is no secret and helps whoever reads the log. */
    @Test
    fun anUnprotectedRequestIsLoggedWithItsPath() = runTest {
        val setup = setup(policy = AccessPolicy.Public)

        assertEquals(RESPONSE_BODY, setup.client(security = null).get(setup.uri).payloadAsText())

        val showing = records.filter { it.shows(PATH) }.map { it.tag }.toSet()
        assertTrue(showing.containsAll(listOf(LogTags.COAP_CLIENT, LogTags.COAP_EXCHANGE, LogTags.COAP_SERVER)), "$showing")
    }

    @Test
    fun aRefusedProtectedRequestIsLoggedWithoutItsPath() = runTest {
        val setup = setup(policy = AccessPolicy { false })

        assertEquals(CoapCode.FORBIDDEN, setup.protectedClient().get(setup.uri).code)

        assertTrue(records.any { it.message.startsWith("Refused protected 0.01 GET by OSCORE rid=0a") }, "$records")
        assertEquals(emptyList(), leaks())
    }

    @Test
    fun aPolicyThatThrowsIsLoggedWithoutTheProtectedPath() = runTest {
        val setup = setup(policy = AccessPolicy { error("policy store down") })

        assertEquals(CoapCode.INTERNAL_SERVER_ERROR, setup.protectedClient().get(setup.uri).code)

        val failure = records.single { it.level == LogLevel.ERROR }
        assertEquals("Failed to answer protected 0.01 GET by OSCORE rid=0a", failure.message)
        assertEquals(emptyList(), leaks())
    }

    /** Which handler failed is what an operator must know: the path of this server's own resource, and not who asked. */
    @Test
    fun aHandlerThatThrowsIsLoggedWithItsOwnPathButNoPeer() = runTest {
        val setup = setup()

        assertEquals(CoapCode.INTERNAL_SERVER_ERROR, setup.protectedClient().request(CoapRequest(CoapCode.DELETE, setup.uri)).code)

        val failure = records.single { it.level == LogLevel.ERROR }
        assertEquals("Handler of /$PATH failed on 0.04 DELETE", failure.message)
        assertEquals(emptyMap(), failure.fields)
        assertEquals(listOf(failure), leaks())
    }

    @Test
    fun aResponseThatCannotBeProtectedIsLoggedWithoutTheProtectedPath() = runTest {
        val setup = setup(decorate = ::failing)

        // The unprotected 5.00 is no answer to a protected request (ADR 0008).
        assertFailsWith<CoapException> { setup.protectedClient().get(setup.uri) }

        val failure = records.single { it.level == LogLevel.ERROR }
        assertTrue(failure.message.startsWith("Could not send 2.05 Content for protected 0.01 GET by OSCORE rid=0a to "), failure.message)
        assertEquals(emptyList(), leaks())
    }

    /** The caller gets the exception, so there is one line at DEBUG, and it does not name what was not sent. */
    @Test
    fun aRequestWithoutAContextIsLoggedWithoutWhatItWouldHaveHidden() = runTest {
        val setup = setup()
        val client = setup.client(OscoreClient({ _, _ -> null }, loggers))

        assertFailsWith<CoapException> { client.get(setup.uri) }

        assertEquals(LogLevel.DEBUG, records.single { it.message.startsWith("No OSCORE context") }.level)
        assertEquals(emptyList(), leaks())
        assertEquals(emptyList(), loud())
    }

    /**
     * RFC 7252 §11.4: a source address proves nothing, so anybody can send these at network rate. Each is one of the
     * rejections of RFC 8613 §8.2, or the Echo challenge of Appendix B.1.2, which a recorded request provokes.
     */
    @Test
    fun whatAnAttackerSendsToAServerIsLoggedAtDebug() = runTest {
        for (isRestarted in listOf(false, true)) {
            val setup = setup(isRestarted)
            setup.protectedClient().get(setup.uri)
            val recorded = setup.sent.last { it.options.oscore != null }
            val attacker = Endpoint.Udp("192.0.2.66", 5683)
            val option = checkNotNull(recorded.options.oscore)
            val before = setup.events.count { it is EndpointEvent.SecurityRejected }
            val attacks = listOf(
                "replay" to recorded,
                "forgery" to recorded.toBuilder().apply {
                    options { oscore(option.copyOf().also { it[1] = 0x7f }) }
                    payload = payload.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
                }.build(),
                "unknown kid" to recorded.toBuilder().apply { options { oscore(option.copyOf().also { it[it.lastIndex] = 0x63 }) } }.build(),
                "malformed option" to recorded.toBuilder().apply { options { oscore(byteArrayOf(0xe0.toByte())) } }.build(),
            )
            for ((index, attack) in attacks.withIndex()) {
                val message = attack.second.toBuilder().apply { type = CoapMessageType.CON; messageId = 0x4000 + index }.build()
                setup.network.spoof(attacker, setup.transport.localEndpoint, UdpMessageCodec.encode(message))
            }
            delay(1.seconds)

            assertEquals(attacks.size, setup.events.count { it is EndpointEvent.SecurityRejected } - before, "restarted: $isRestarted")
            assertEquals(emptyList(), loud(), "restarted: $isRestarted")
            assertEquals(emptyList(), leaks())
        }
    }

    @Test
    fun aChallengeForFreshnessIsLoggedAtDebug() = runTest {
        val setup = setup(isRestarted = true)

        assertEquals(RESPONSE_BODY, setup.protectedClient().get(setup.uri).payloadAsText())

        assertEquals(LogLevel.DEBUG, records.single { it.message.startsWith("Challenging ") }.level)
        assertEquals(emptyList(), loud())
    }

    /** RFC 8613 Appendix B.2: anybody who recorded a first request can have the server answer it with an R2. */
    @Test
    fun rfc8613AppendixB2ANewContextIsLoggedAtDebug() = runTest {
        val setup = setup(repository = ServerRederivation(listOf(serverParameters), crypto))
        val client = setup.client(OscoreClient(ClientRederivation(clientParameters, crypto), loggers))

        assertEquals(RESPONSE_BODY, client.get(setup.uri).payloadAsText())
        val replay = setup.sent.first().toBuilder().apply { messageId = 0x4000 }.build()
        val elsewhere = Endpoint.Udp("192.0.2.66", 5683)
        setup.network.spoof(elsewhere, setup.transport.localEndpoint, UdpMessageCodec.encode(replay))
        delay(1.seconds)

        val new = records.filter { it.message.startsWith("New context for ") }
        assertEquals(List(2) { LogLevel.DEBUG }, new.map { it.level })
        assertEquals(LogLevel.DEBUG, records.single { "does not know SecurityContext" in it.message }.level)
        assertEquals(emptyList(), loud())
        assertEquals(emptyList(), leaks())
    }

    /** RFC 8613 §8.4: a response that does not verify is dropped, and so is one in clear that is no OSCORE error. */
    @Test
    fun whatAnAttackerSendsToAClientIsLoggedAtDebug() = runTest {
        val tampered = setup(onServerSend = { message ->
            if (message.payload.isEmpty()) message else message.toBuilder().apply { payload = message.payload.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() } }.build()
        })
        assertFailsWith<CoapException> { tampered.protectedClient().get(tampered.uri) }
        assertTrue(records.any { "Dropped a response" in it.message }, "$records")

        val stripped = setup(onServerSend = { message ->
            if (message.isResponse) CoapMessage.build { type = message.type; code = CoapCode.CONTENT; messageId = message.messageId; token = message.token } else message
        })
        assertFailsWith<CoapException> { stripped.protectedClient().get(stripped.uri) }
        assertTrue(records.any { "Dropped an unprotected 2.05 Content" in it.message }, "$records")

        assertEquals(emptyList(), loud())
        assertEquals(emptyList(), leaks())
    }

    private companion object {
        const val PATH = "vault-door"
        const val QUERY = "pin=4711"
        const val REQUEST_BODY = "open-sesame"
        const val RESPONSE_BODY = "door-is-open"
    }
}
