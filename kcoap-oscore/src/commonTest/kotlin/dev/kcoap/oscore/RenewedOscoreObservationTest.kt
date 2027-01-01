package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.observeWithRetry
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.common.hexToBytes
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.RebindingTransport
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * Observations under OSCORE that register again (RFC 7641 §3.3.1, RFC 8613 §4.1.3.5): each registration is a request of
 * its own, with a nonce of its own, and the notifications after it belong to it.
 */
class RenewedOscoreObservationTest {
    // Real cryptography under CoAP timers: on WebCrypto it must not let virtual time run.
    private val crypto = InstantCrypto(DefaultCryptoBackend())
    private val secret = "0102030405060708090a0b0c0d0e0f10".hexToBytes()
    private val clientParameters =
        SecurityContextParameters(secret, senderId = byteArrayOf(0x0a), recipientId = byteArrayOf(0x0b))
    private val serverParameters =
        SecurityContextParameters(secret, senderId = byteArrayOf(0x0b), recipientId = byteArrayOf(0x0a))
    private val request = CoapRequest(CoapCode.GET, CoapUri.parse(URI))

    private class Counter(var value: Int = 0) : ObservableResource("counter") {
        override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content("$value")

        fun change(newValue: Int) {
            value = newValue
            notifyObservers()
        }
    }

    private inner class Setup(private val test: TestScope) {
        val network = InMemoryNetwork(test.backgroundScope, Random(1))
        private var server: CoapServer? = null

        /** What the client sent and received. */
        val wire = mutableListOf<CoapMessage>()

        /** Starts the server with [security], in place of the one before, which ends without a word. */
        suspend fun start(counter: Counter, security: OscoreServer) {
            server?.close()
            server?.endpoint?.close()
            val config = CoapEndpointConfig {
                timeSource = test.testScheduler.timeSource
                random = Random(1)
            }
            val endpoint = CoapEndpoint(network.attach(SERVER), test.backgroundScope, config)
            server = CoapServer(endpoint, CoapServerConfig(security = security)) { add(counter) }
        }

        suspend fun client(security: ClientMessageSecurity, transport: DatagramTransport? = null): CoapClient {
            val recorder = object : MessageInterceptor {
                override fun onSend(to: Endpoint, message: CoapMessage): CoapMessage = message.also { wire += it }
                override fun onReceive(from: Endpoint, message: CoapMessage): CoapMessage = message.also { wire += it }
            }
            val config = CoapEndpointConfig {
                timeSource = test.testScheduler.timeSource
                random = Random(2)
                interceptors = listOf(recorder)
            }
            val endpoint = CoapEndpoint(transport ?: network.attach(), test.backgroundScope, config)
            return CoapClient(endpoint, CoapClientConfig { this.security = security })
        }

        val registrations: List<CoapMessage> get() = wire.filter { it.isRequest && it.options.observe == 0L }
    }

    private suspend fun fresh() =
        OscoreServer(InMemoryContextRepository().apply { add(ephemeralContext(serverParameters, crypto)) })

    private suspend fun TestScope.watch(setup: Setup, client: CoapClient): List<String> {
        val values = mutableListOf<String>()
        backgroundScope.launch { client.observe(URI).collect { values += it.payloadAsText() } }
        delay(1.seconds)
        assertEquals(1, setup.registrations.size)
        return values
    }

    @Test
    fun eachRegistrationHasANonceOfItsOwn() = runTest {
        val setup = Setup(this)
        val counter = Counter()
        setup.start(counter, fresh())
        val values = watch(setup, setup.client(OscoreClient(ephemeralContext(clientParameters, crypto))))
        delay(10.minutes)
        assertEquals(listOf("0"), values)
        assertEquals(1, counter.observerCount)
        val registrations = setup.registrations
        assertTrue(registrations.size in 8..10, "${registrations.size}")
        assertEquals(1, registrations.map { it.tokenHex }.distinct().size)
        val partialIvs = registrations.map { it.options.oscore!!.toList() }
        assertEquals(registrations.size, partialIvs.distinct().size, "a Partial IV each")
        repeat(3) {
            counter.change(it + 1)
            delay(1.seconds)
        }
        assertEquals(listOf("0", "1", "2", "3"), values)
    }

    /** RFC 8613 Appendix B.1.2: it has the keys still, and asks for an Echo first. */
    @Test
    fun aServerThatRestartedWithItsContextGetsItsObserverBack() = runTest {
        val setup = Setup(this)
        setup.start(Counter(), fresh())
        val values = watch(setup, setup.client(OscoreClient(ephemeralContext(clientParameters, crypto))))
        val counter = Counter(5)
        val restored = InMemoryContextRepository().apply { add(restoredContext(serverParameters, crypto)) }
        setup.start(counter, OscoreServer(restored))
        delay(80.seconds)
        assertEquals(listOf("0", "5"), values)
        assertEquals(1, counter.observerCount)
        assertEquals(3, setup.registrations.size)
        counter.change(6)
        delay(1.seconds)
        assertEquals(listOf("0", "5", "6"), values)
    }

    /** RFC 8613 Appendix B.2: it derives another context with the client, which a new observation begins with. */
    @Test
    fun aServerThatDerivesItsContextAgainGetsANewObservation() = runTest {
        val setup = Setup(this)
        fun server() = OscoreServer(ServerRederivation(listOf(serverParameters), crypto, testScheduler.timeSource))
        setup.start(Counter(), server())
        val client = setup.client(OscoreClient(ClientRederivation(clientParameters, crypto, testScheduler.timeSource)))
        val values = mutableListOf<String>()
        val interruptions = mutableListOf<CoapException.Reason>()
        // No keys to renew: the security layer does that by itself, with the next request.
        backgroundScope.launch {
            client.observeWithRetry(request, onInterruption = { interruptions += it.reason })
                .collect { values += it.payloadAsText() }
        }
        delay(1.seconds)
        val counter = Counter(5)
        setup.start(counter, server())
        delay(10.minutes)
        assertEquals(listOf("0", "5"), values)
        assertEquals(1, interruptions.size, "$interruptions")
        counter.change(6)
        delay(1.seconds)
        assertEquals(listOf("0", "5", "6"), values)
        assertEquals(1, counter.observerCount)
    }

    /**
     * The registration is transmitted again from another address, since its answer was lost with the old one. To the server
     * that is no duplicate but a replay, which it refuses. So one refusal does not say that the keys are lost.
     */
    @Test
    fun aRegistrationThatCameTwiceDoesNotCostTheKeys() = runTest {
        val setup = Setup(this)
        val counter = Counter()
        setup.start(counter, fresh())
        val (old, new) = List(2) { setup.network.attach() }
        val transport = RebindingTransport(old, new, switchAt = 1, oldAddressReceives = false)
        val client = setup.client(OscoreClient(ephemeralContext(clientParameters, crypto)), transport)
        val values = mutableListOf<String>()
        val interruptions = mutableListOf<CoapException.Reason>()
        backgroundScope.launch {
            client.observeWithRetry(request, onInterruption = { interruptions += it.reason })
                .collect { values += it.payloadAsText() }
        }
        delay(10.seconds)
        assertEquals(listOf(CoapException.Reason.UNVERIFIED_RESPONSE), interruptions)
        assertEquals(listOf("0"), values)
        counter.change(1)
        delay(1.seconds)
        assertEquals(listOf("0", "1"), values)
    }

    /** ADR 0008: its 4.01 cannot be verified, and answers the registration all the same. The application needs new keys. */
    @Test
    fun aServerThatLostItsKeysEndsTheObservation() = runTest {
        val setup = Setup(this)
        setup.start(Counter(), fresh())
        val client = setup.client(OscoreClient(ephemeralContext(clientParameters, crypto)))
        val interruptions = mutableListOf<CoapException.Reason>()
        val end = async {
            runCatching {
                client.observeWithRetry(request, onInterruption = { interruptions += it.reason })
                    .collect { }
            }
        }
        delay(1.seconds)
        setup.start(Counter(), OscoreServer(InMemoryContextRepository()))
        val failure = assertIs<CoapException>(end.await().exceptionOrNull())
        assertEquals(CoapException.Reason.UNVERIFIED_RESPONSE, failure.reason)
        val refusals = listOf(CoapException.Reason.UNVERIFIED_RESPONSE)
        assertEquals(refusals, interruptions, "the keys might have been older ones")
        assertEquals(3, setup.registrations.size)
    }

    private companion object {
        val SERVER = Endpoint.Udp("192.0.2.7", 5683)
        const val URI = "coap://192.0.2.7/counter"
    }
}
