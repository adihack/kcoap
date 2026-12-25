package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.EndpointResolver
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.security.SecurityIdentity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapResource
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEventListener
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogRecord
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.log.plus
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout

/**
 * One failure boundary for every callback of the application: whatever a callback throws, the caller gets an answer,
 * an event or a log record says what happened, and the endpoint serves the next request. Each case runs with an
 * exception, with an expired `withTimeout` of the callback's own, which is a [CancellationException] although nobody
 * cancelled the coroutine that ran it, and with an error of JavaScript itself, which is no exception to Kotlin
 * ([throwNativeError]), over datagrams and over a connection.
 */
class CallbackFailureTest {
    private enum class Failure { EXCEPTION, TIMEOUT, NATIVE }

    private enum class Transport { UDP, CONNECTION }

    /** What the callback under test does: fails while [isOn], in the way of [failure]. */
    private class Fault(private val failure: Failure) {
        var isOn = true
        var strikes = 0
            private set

        /** For a callback that suspends. */
        suspend fun strike() {
            if (!isOn) return
            strikes++
            when (failure) {
                Failure.EXCEPTION -> error(MESSAGE)
                Failure.TIMEOUT -> withTimeout(TIMEOUT) { awaitCancellation() }
                Failure.NATIVE -> throwNativeError()
            }
        }

        private var timeout: TimeoutCancellationException? = null

        /** Has the exception ready for [strikeNow]. */
        suspend fun prepare() {
            timeout = assertFailsWith<TimeoutCancellationException> { withTimeout(TIMEOUT) { awaitCancellation() } }
        }

        /** For a callback that cannot suspend; it may still throw the expired timeout of work it waited for. */
        fun strikeNow() {
            if (!isOn) return
            strikes++
            when (failure) {
                Failure.EXCEPTION -> error(MESSAGE)
                Failure.TIMEOUT -> throw checkNotNull(timeout)
                Failure.NATIVE -> throwNativeError()
            }
        }

        fun caused(error: Throwable?): Boolean = when (failure) {
            Failure.EXCEPTION -> error?.message == MESSAGE
            Failure.TIMEOUT -> error is TimeoutCancellationException
            Failure.NATIVE -> error is Exception && error.cause.let { it != null && it !is Exception }
        }

        private companion object {
            const val MESSAGE = "the callback failed"
            val TIMEOUT = 1.seconds
        }
    }

    /** A client and a server over [transport], with what they logged and reported. */
    private class Stack(private val test: TestScope, val transport: Transport, val fault: Fault) {
        private val datagrams = StackFixture(test)
        private val connections = ReliableFixture(test)
        val events: List<EndpointEvent> get() = if (transport == Transport.UDP) datagrams.events else connections.events
        val records = mutableListOf<LogRecord>()
        val errors: List<LogRecord> get() = records.filter { it.level == LogLevel.ERROR }
        private var address = ""
        lateinit var client: CoapClient
        lateinit var server: CoapServer

        fun endpointConfig(sink: LogSink = LogSink { records += it }, configure: CoapEndpointConfig.Builder.() -> Unit = {}) =
            (if (transport == Transport.UDP) datagrams.endpointConfig() else connections.endpointConfig()).toBuilder().apply {
                loggerFactory = LoggerFactory(LogConfig.build { level = LogLevel.TRACE; this.sink = sink })
                configure()
            }.build()

        suspend fun start(
            server: CoapServerConfig = CoapServerConfig(),
            serverEndpoint: CoapEndpointConfig = endpointConfig(),
            client: CoapClientConfig = CoapClientConfig { requestTimeout = REQUEST_TIMEOUT },
            clientEndpoint: CoapEndpointConfig = endpointConfig(),
            routes: ResourceBuilder.() -> Unit = { resource("r") { get { CoapResponse.content("ok") } } },
        ) {
            if (transport == Transport.UDP) {
                this.server = datagrams.server(server, serverEndpoint, routes = routes)
                address = datagrams.uri(this.server)
                this.client = datagrams.client(client, clientEndpoint)
            } else {
                // On an endpoint the test owns, so that a stopped server leaves its connection open.
                val endpoint = CoapEndpoint(test.backgroundScope, serverEndpoint, listeners = listOf(connections.listen()))
                this.server = CoapServer(endpoint, server, routes)
                address = connections.uri()
                this.client = connections.client(client, clientEndpoint)
            }
        }

        fun uri(path: String) = "$address$path"

        val completed: List<EndpointEvent.RequestCompleted> get() = events.filterIsInstance<EndpointEvent.RequestCompleted>()
    }

    /**
     * What the caller of the failing request gets, and the code the server reports for the request as [completed]: null
     * when it never saw the request, or reports nothing.
     */
    private sealed interface Outcome {
        val completed: CoapCode?

        class Answer(
            val code: CoapCode,
            override val completed: CoapCode? = code,
            val check: (CoapResponse) -> Unit = {},
        ) : Outcome

        /** [isCause] says that the exception of the callback is the cause of the one the caller gets. */
        class Failed(
            val reason: CoapException.Reason,
            override val completed: CoapCode? = null,
            val isCause: Boolean = true,
        ) : Outcome
    }

    /**
     * One kind of callback: [arrange] starts the stack with a callback that runs the fault, [path] is what the client
     * asks for, [outcome] what it gets, and [log] the start of the one ERROR record that has the callback's exception,
     * null when only the caller gets it.
     */
    private class Case(
        val name: String,
        val outcome: (Transport) -> Outcome,
        val log: String?,
        val path: String = "/r",
        val arrange: suspend Stack.() -> Unit,
    )

    private val cases: List<Case> = listOf(
        Case("resource handler", answers5_00, "Handler of /r failed on 0.01 GET") {
            start { resource("r") { get { fault.strike(); CoapResponse.content("ok") } } }
        },
        Case("access policy", answers5_00, "Failed to answer 0.01 GET /r") {
            start(server = CoapServerConfig(defaultAccess = policy { fault.strike(); true }))
        },
        Case("access policy asked by discovery", { Outcome.Answer(CoapCode.CONTENT) { assertEquals("", it.payloadAsText()) } },
            "The access policy of /r failed; /.well-known/core leaves it out", path = "/.well-known/core") {
            start { resource("r") { access = policy { fault.strike(); true }; get { CoapResponse.content("ok") } } }
        },
        Case("verification of a request", answers5_00, "The security layer failed on a request") {
            start(server = CoapServerConfig(security = ServerSecurity(onRequest = { fault.strike() })))
        },
        Case("protection of a response", answers5_00, "Could not send 2.05 Content for protected 0.01 GET by ") {
            start(server = CoapServerConfig(security = ServerSecurity(onResponse = { fault.strike() })))
        },
        Case("protection of a challenge", answers5_00, "Could not send the security challenge") {
            start(server = CoapServerConfig(security = ServerSecurity(challenges = { fault.isOn }, onResponse = { fault.strike() })))
        },
        Case("event listener", { Outcome.Answer(CoapCode.CONTENT, completed = null) }, "Event listener failed on RequestCompleted") {
            fault.prepare()
            start(serverEndpoint = endpointConfig {
                eventListener = EndpointEventListener { if (it is EndpointEvent.RequestCompleted) fault.strikeNow() }
            })
        },
        Case("log sink", { Outcome.Answer(CoapCode.CONTENT) }, "The log sink ") {
            fault.prepare()
            start(serverEndpoint = endpointConfig(LogSink { fault.strikeNow() } + LogSink { records += it }))
        },
        Case("interceptor", ::answeredOnceRetransmitted, "Interceptor ") {
            fault.prepare()
            val once = object : MessageInterceptor {
                override fun onReceive(from: Endpoint, message: CoapMessage): CoapMessage? {
                    if (message.isRequest && fault.strikes == 0) fault.strikeNow()
                    return message
                }
            }
            start(serverEndpoint = endpointConfig { interceptors = listOf(once) })
        },
        Case("host lookup of the client", { Outcome.Failed(CoapException.Reason.UNRESOLVED_HOST) }, log = null) {
            start(client = clientConfig {
                resolver = EndpointResolver { fault.strike(); EndpointResolver.Default.resolve(it) }
            })
        },
        Case("protection of a request", { Outcome.Failed(CoapException.Reason.SECURITY) }, log = null) {
            start(client = clientConfig { security = ClientSecurity(onRequest = { fault.strike() }) })
        },
        Case("verification of a response", { Outcome.Failed(CoapException.Reason.RESPONSE_TIMEOUT, completed = CoapCode.CONTENT) },
            "The security layer failed on a response") {
            start(client = clientConfig { security = ClientSecurity(onResponse = { fault.strike() }) })
        },
    )

    @Test
    fun aFailingCallbackIsAnsweredReportedAndForgotten() = runTest {
        for (case in cases) for (transport in Transport.entries) for (failure in Failure.entries) {
            val what = "${case.name}, $failure over $transport"
            val stack = Stack(this, transport, Fault(failure))
            case.arrange(stack)

            val expected = case.outcome(transport)
            val result = runCatching { stack.client.get(stack.uri(case.path)) }
            when (expected) {
                is Outcome.Answer -> {
                    val response = result.getOrElse { throw AssertionError("$what: no answer", it) }
                    assertEquals(expected.code, response.code, what)
                    expected.check(response)
                }
                is Outcome.Failed -> {
                    val error = assertIs<CoapException>(result.exceptionOrNull(), what)
                    assertEquals(expected.reason, error.reason, what)
                    assertEquals(expected.isCause, stack.fault.caused(error.cause), "$what: the cause is ${error.cause}")
                }
            }
            assertTrue(stack.fault.strikes > 0, "$what: the callback ran")
            if (case.log == null) {
                assertEquals(emptyList(), stack.errors.map { it.message }, "$what: the caller got the exception, no log")
            } else {
                val record = stack.errors.singleOrNull() ?: throw AssertionError("$what: one ERROR record, not ${stack.errors}")
                assertTrue(record.message.startsWith(case.log), "$what: ${record.message}")
                assertTrue(stack.fault.caused(record.error), "$what: ${record.error}")
            }
            assertEquals(listOfNotNull(expected.completed), stack.completed.map { it.responseCode }, "$what: RequestCompleted")

            stack.fault.isOn = false
            assertEquals("ok", stack.client.get(stack.uri("/r")).payloadAsText(), "$what: the next request")
            stack.client.endpoint.close()
        }
    }

    /** Runs [block] for a callback that works until the test turns its fault on, on every transport, failing both ways. */
    private suspend fun TestScope.forEachFault(block: suspend Stack.(String) -> Unit) {
        for (transport in Transport.entries) for (failure in Failure.entries) {
            val stack = Stack(this, transport, Fault(failure).apply { isOn = false })
            stack.block("$failure over $transport")
            stack.client.endpoint.close()
        }
    }

    private class Gauge(
        private val type: CoapMessageType = CoapMessageType.CON,
        private val read: suspend () -> ByteArray = { OK },
    ) : ObservableResource("gauge") {
        override val notificationType: CoapMessageType get() = type

        override suspend fun handleGet(context: RequestContext) = CoapResponse.content(read(), ContentFormat.TEXT_PLAIN)

        fun change() = notifyObservers()
    }

    private fun Stack.observerRemoved() = events.filterIsInstance<EndpointEvent.ObserverRemoved>().single().reason

    @Test
    fun rfc7641Section3_2AHandlerThatFailsOnANotificationEndsTheObservationWith5_00() = runTest {
        forEachFault { what ->
            val gauge = Gauge { fault.strike(); OK }
            start { add(gauge) }
            val observation = async { client.observe(uri("/gauge")).toList() }
            delay(1.seconds)
            assertEquals(1, gauge.observerCount, what)

            fault.isOn = true
            gauge.change()
            val responses = withTimeout(1.minutes) { observation.await() }
            assertEquals(listOf(CoapCode.CONTENT, CoapCode.INTERNAL_SERVER_ERROR), responses.map { it.code }, what)
            assertEquals(EndpointEvent.ObserverRemoved.Reason.ERROR_RESPONSE, observerRemoved(), what)
            val record = errors.single()
            assertEquals("Handler of /gauge failed on 0.01 GET", record.message, what)
            assertTrue(fault.caused(record.error), "$what: ${record.error}")

            fault.isOn = false
            assertEquals("ok", client.get(uri("/gauge")).payloadAsText(), "$what: the next request")
        }
    }

    @Test
    fun aNotificationThatCannotBeProtectedRemovesItsObserver() = runTest {
        forEachFault { what ->
            val gauge = Gauge()
            start(server = CoapServerConfig(security = ServerSecurity(onResponse = { fault.strike() }))) { add(gauge) }
            val observation = async { runCatching { client.observe(uri("/gauge")).toList() } }
            delay(1.seconds)
            assertEquals(1, gauge.observerCount, what)

            fault.isOn = true
            gauge.change()
            delay(2.seconds)
            assertEquals(0, gauge.observerCount, what)
            assertEquals(EndpointEvent.ObserverRemoved.Reason.FAILED, observerRemoved(), what)
            val record = errors.single()
            assertEquals("Failed to notify /gauge", record.message, what)
            assertTrue(fault.caused(record.error), "$what: ${record.error}")

            fault.isOn = false
            assertEquals("ok", client.get(uri("/gauge")).payloadAsText(), "$what: the next request")
            observation.cancel()
        }
    }

    /**
     * Runs [block] with a server that sends a body of 15 blocks of /gauge by Q-Block2 (RFC 9177), whose security layer
     * fails on block [number], counted from 1 over all it sends. MAX_PAYLOADS is 10, so the 12th goes out in the second
     * set, which a timer sends: no request waits for it, and nothing but its boundary would tell of the failure.
     */
    private suspend fun TestScope.forEachFaultOfBlock(number: Int, block: suspend Stack.(Gauge, String) -> Unit) {
        for (failure in Failure.entries) {
            val stack = Stack(this, Transport.UDP, Fault(failure))
            val gauge = Gauge(CoapMessageType.NON) { BODY }
            var protected = 0
            stack.start(
                server = CoapServerConfig(
                    security = ServerSecurity(onResponse = { if (++protected == number) stack.fault.strike() }),
                    amplification = AmplificationPolicy.OFF,
                    qBlock = QBlockServerConfig(isEnabled = true, withMessageSecurity = true),
                ),
                client = clientConfig {
                    qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED)
                    preferredBlockSize = 64
                },
            ) { add(gauge) }
            stack.block(gauge, "$failure on block $number")
            assertEquals(1, stack.fault.strikes, "$failure")
            stack.client.endpoint.close()
        }
    }

    /** What the server logged about blocks it could not send, at WARN, since the exchange goes on without them. */
    private fun Stack.blocksNotSent() =
        records.filter { it.level == LogLevel.WARN && it.message.startsWith("Could not send") }.map { it.message }

    @Test
    fun rfc9177Section4_4ABlockThatCannotBeProtectedIsAskedForAgain() = runTest {
        for (number in listOf(3, 12)) forEachFaultOfBlock(number) { _, what ->
            val response = client.get(uri("/gauge")) { nonConfirmable() }
            assertEquals(BODY.toList(), response.payload.toList(), what)
            assertTrue(blocksNotSent().single().startsWith("Could not send 2.05 Content to "), "$what: ${blocksNotSent()}")
            assertEquals(emptyList(), errors.map { it.message }, what)
            delay(10.minutes)
            assertTrue(server.qBlock.state().isEmpty, "$what: ${server.qBlock.state()}")
        }
    }

    @Test
    fun rfc9177Section4_5ABlockOfANotificationThatCannotBeProtectedRemovesItsObserver() = runTest {
        for (number in listOf(15 + 3, 15 + 12)) forEachFaultOfBlock(number) { gauge, what ->
            val responses = mutableListOf<CoapResponse>()
            val observation = backgroundScope.launch {
                client.observe(uri("/gauge")) { nonConfirmable() }.collect { responses += it }
            }
            delay(10.seconds)
            assertEquals(1, gauge.observerCount, what)
            assertEquals(1, responses.size, what)

            gauge.change()
            delay(10.seconds)
            assertEquals(0, gauge.observerCount, what)
            assertEquals(EndpointEvent.ObserverRemoved.Reason.FAILED, observerRemoved(), what)
            assertTrue(blocksNotSent().single().startsWith("Could not send block ${number - 16} of a notification to "), "$what: ${blocksNotSent()}")
            assertEquals(emptyList(), errors.map { it.message }, what)
            observation.cancel()
            delay(10.minutes)
            assertTrue(server.qBlock.state().isEmpty, "$what: ${server.qBlock.state()}")
        }
    }

    /** The other side of the boundary: a stopped server cancels its handlers, which is nobody's failure. */
    @Test
    fun aHandlerCancelledWithItsServerIsNoFailure() = runTest {
        for (transport in Transport.entries) {
            val stack = Stack(this, transport, Fault(Failure.TIMEOUT))
            stack.start { resource("slow") { get { awaitCancellation() } } }
            val pending = async { runCatching { stack.client.get(stack.uri("/slow")) } }
            delay(2.seconds)
            stack.server.close()

            val result = pending.await()
            if (transport == Transport.CONNECTION) {
                assertEquals(CoapCode.SERVICE_UNAVAILABLE, result.getOrThrow().code, "RFC 8323 §3.3")
            } else {
                assertIs<CoapException>(result.exceptionOrNull(), "an Empty ACK, then nothing: the endpoint is gone")
            }
            assertEquals(emptyList(), stack.errors.map { it.message }, "$transport")
            assertEquals(emptyList(), stack.completed, "$transport: nothing was completed")
            stack.client.endpoint.close()
        }
    }

    /** What a resource declares is application code as well; it runs before there is anything to answer with. */
    @Test
    fun aResourceWhosePolicyCannotBeReadIsAnsweredWith5_00() = runTest {
        forEachFault { what ->
            fault.prepare()
            start {
                add(object : CoapResource("r") {
                    override val access: AccessPolicy? get() = null.also { fault.strikeNow() }

                    override suspend fun handleGet(context: RequestContext) = CoapResponse.content("ok")
                })
            }
            fault.isOn = true
            assertEquals(CoapCode.INTERNAL_SERVER_ERROR, client.get(uri("/r")).code, what)
            assertTrue(errors.single().message.startsWith("Failed to answer 0.01 GET /r"), what)
            assertEquals(listOf(CoapCode.INTERNAL_SERVER_ERROR), completed.map { it.responseCode }, what)

            fault.isOn = false
            assertEquals("ok", client.get(uri("/r")).payloadAsText(), "$what: the next request")
        }
    }

    /** RFC 7967 §2: a suppressed response still takes an Empty ACK, here one that an interceptor makes too large. */
    @Test
    fun aRequestThatCannotEvenBeAcknowledgedIsStillAnsweredAndReported() = runTest {
        val stack = Stack(this, Transport.UDP, Fault(Failure.EXCEPTION))
        val inflate = object : MessageInterceptor {
            override fun onSend(to: Endpoint, message: CoapMessage): CoapMessage? {
                if (message.type != CoapMessageType.ACK || !message.isEmpty) return message
                return message.toBuilder().apply { code = CoapCode.CONTENT; payload = ByteArray(2000) }.build()
            }
        }
        stack.start(serverEndpoint = stack.endpointConfig { interceptors = listOf(inflate) })
        val response = stack.client.get(stack.uri("/r")) { options { noResponse(2) } }
        assertEquals(CoapCode.INTERNAL_SERVER_ERROR, response.code)
        assertEquals(0L, response.options.maxAge)
        val message = stack.errors.single().message
        assertTrue(message.startsWith("Failed to send the answer to 0.01 GET from "), message)
        assertTrue("/r" !in message, "RFC 8613 §4.1: a path may have come encrypted, so the line leaves it out: $message")
        assertEquals(listOf(CoapCode.INTERNAL_SERVER_ERROR), stack.completed.map { it.responseCode })
    }

    private companion object {
        val REQUEST_TIMEOUT = 5.minutes
        val OK = "ok".encodeToByteArray()

        /** 15 blocks of 64 bytes. */
        val BODY = ByteArray(15 * 64) { it.toByte() }

        val answers5_00: (Transport) -> Outcome = { Outcome.Answer(CoapCode.INTERNAL_SERVER_ERROR) }

        /** A message that an interceptor fails on is lost: UDP sends it again, a connection has nothing for that. */
        fun answeredOnceRetransmitted(transport: Transport): Outcome = when (transport) {
            Transport.UDP -> Outcome.Answer(CoapCode.CONTENT)
            Transport.CONNECTION -> Outcome.Failed(CoapException.Reason.RESPONSE_TIMEOUT, isCause = false)
        }

        fun clientConfig(configure: CoapClientConfig.Builder.() -> Unit) = CoapClientConfig {
            requestTimeout = REQUEST_TIMEOUT
            configure()
        }

        fun policy(permits: suspend () -> Boolean) = AccessPolicy { permits() }
    }

    /** One for all requests: the blocks of a body are kept for the identity that asked for it. */
    private object Anyone : SecurityIdentity {
        override val description: String = "anyone"
    }

    /** Message security that changes nothing in the messages, with callbacks for what may fail. */
    private class ServerSecurity(
        val challenges: () -> Boolean = { false },
        val onRequest: suspend () -> Unit = {},
        val onResponse: suspend () -> Unit = {},
    ) : ServerMessageSecurity {
        override suspend fun unprotectRequest(request: CoapMessage, peer: Endpoint): UnprotectedRequest {
            onRequest()
            return object : SimpleUnprotected {
                override val message: CoapMessage = request
                override val identity: SecurityIdentity = Anyone
                override val challenge: CoapMessage? =
                    if (challenges()) CoapMessage.response(request, CoapCode.UNAUTHORIZED) else null

                override suspend fun protectResponse(response: CoapMessage): CoapMessage {
                    onResponse()
                    return response
                }
            }
        }
    }

    private class ClientSecurity(
        val onRequest: suspend () -> Unit = {},
        val onResponse: suspend () -> Unit = {},
    ) : ClientMessageSecurity {
        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest {
            onRequest()
            return object : SimpleProtected {
                override val message: CoapMessage = request

                override suspend fun unprotectResponse(response: CoapMessage): ResponseVerification {
                    onResponse()
                    return ResponseVerification.Verified(response)
                }
            }
        }
    }
}
