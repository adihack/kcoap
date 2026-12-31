package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent.SecurityRejected
import dev.kcoap.coap.stack.EndpointEventListener
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.common.hexToBytes
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.ktor.KtorUdpTransport
import java.io.File
import java.net.DatagramSocket
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

/**
 * RFC 8613 Appendix B.2 against libcoap v4.3.5b with `rfc8613_b_2`, in both roles and over real UDP: no side keeps a
 * sequence number, and either is restarted.
 */
class RederivationInteropTest {
    private val crypto = DefaultCryptoBackend()
    private val secret = "0102030405060708090a0b0c0d0e0f10"
    private val salt = "9e7ca92223786340"
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val containers = mutableListOf<String>()
    private val confDir: File = Files.createTempDirectory("kcoap-rederivation").toFile()

    @AfterTest
    fun cleanUp() {
        containers.forEach(Docker::remove)
        scope.cancel()
        confDir.deleteRecursively()
    }

    private fun parameters(sender: String, recipient: String) =
        SecurityContextParameters(secret.hexToBytes(), sender.hexToBytes(), recipient.hexToBytes(), salt.hexToBytes())

    private fun association() = ClientRederivation(parameters("01", "02"), crypto)

    private fun writeConf(name: String, sender: String, recipient: String) {
        File(confDir, name).writeText(
            """
            master_secret,hex,"$secret"
            master_salt,hex,"$salt"
            sender_id,hex,"$sender"
            recipient_id,hex,"$recipient"
            rfc8613_b_2,bool,true
            """.trimIndent() + "\n",
        )
    }

    private fun body(size: Int): String = (0 until size).joinToString("") { ('a' + it % 26).toString() }

    /** What a kcoap client does with libcoap's server: requests with bodies both ways, and an observation. */
    private suspend fun useServer(client: CoapClient, server: String, name: String) {
        val resource = "$server/$name"
        val big = body(3_000)
        assertEquals(CoapCode.CREATED, client.put(resource, big.encodeToByteArray(), ContentFormat.TEXT_PLAIN).code)
        assertEquals(big, client.get(resource).payloadAsText())
        val ticks = client.observe("$server/time").take(2).toList()
        assertEquals(List(2) { CoapCode.CONTENT }, ticks.map { it.code })
    }

    @Test
    fun rfc8613AppendixB2KcoapClientAgainstLibcoapServer() = runBlocking {
        Docker.assumeLibcoap()
        val port = DatagramSocket(0).use { it.localPort }
        val server = "coap://127.0.0.1:$port"
        writeConf("server.conf", sender = "02", recipient = "01")
        fun startServer() {
            containers += Docker.server(
                confDir, "coap-server", "-A", "127.0.0.1", "-p", "$port",
                "-E", "/conf/server.conf", "-d", "5", "-v", "7",
            )
        }

        val wire = CopyOnWriteArrayList<CoapMessage>()
        val recorder = object : MessageInterceptor {
            override fun onSend(to: Endpoint, message: CoapMessage): CoapMessage = message.also { wire += it }

            override fun onReceive(from: Endpoint, message: CoapMessage): CoapMessage = message.also { wire += it }
        }

        suspend fun startClient(): CoapClient {
            val config = CoapClientConfig {
                security = OscoreClient(association())
                requestTimeout = 5.seconds
            }
            val endpoint = CoapEndpointConfig { interceptors = listOf(recorder) }
            return CoapClient(KtorUdpTransport.bind("127.0.0.1"), scope, config, endpoint)
        }

        startServer()
        try {
            withTimeout(60.seconds) {
                val client = startClient()
                waitUntilUp { client.ping(server) }
                useServer(client, server, "first")
                assertOneRun(wire)

                val restarted = startClient()
                useServer(restarted, server, "second")
                assertOneRun(wire)
                restarted.close()

                // The other client's context is still there. The server that starts next has none.
                useServer(client, server, "third")
                assertEquals(0, runs(wire))
                Docker.remove(containers.last())
                startServer()
                waitUntilUp { client.ping(server) }
                wire.clear()
                // It takes an ID Context for a new one only when that is wrapped, as the ID is in the request after
                // this.
                val failure = assertFailsWith<CoapException> { client.get("$server/time") }
                assertTrue(failure.reason in UNANSWERED, "$failure")
                assertEquals(0, runs(wire))
                useServer(client, server, "fourth")
                assertOneRun(wire)
                client.close()
            }
        } catch (e: Throwable) {
            System.err.println("libcoap log:\n${Docker.logs(containers.last()).takeLast(20_000)}")
            throw e
        }
    }

    /**
     * A request that nobody answers costs one more at most, also after [ClientRederivation.renew]. And that together with
     * a new client, which is a new session to libcoap, is what the README has for requests that go on failing.
     */
    @Test
    fun rfc8613AppendixB2KcoapClientGetsOverALostRequestToLibcoapServer() = runBlocking {
        Docker.assumeLibcoap()
        val port = DatagramSocket(0).use { it.localPort }
        val server = "coap://127.0.0.1:$port"
        writeConf("server.conf", sender = "02", recipient = "01")
        containers += Docker.server(
            confDir, "coap-server", "-A", "127.0.0.1", "-p", "$port", "-E", "/conf/server.conf", "-d", "5", "-v", "7",
        )
        val isCut = AtomicBoolean(false)
        val link = object : MessageInterceptor {
            override fun onSend(to: Endpoint, message: CoapMessage): CoapMessage? = message.takeUnless { isCut.get() }
        }

        suspend fun startClient(association: ClientRederivation): CoapClient {
            val config = CoapClientConfig {
                security = OscoreClient(association)
                requestTimeout = 2.seconds
            }
            val endpoint = CoapEndpointConfig { interceptors = listOf(link) }
            return CoapClient(KtorUdpTransport.bind("127.0.0.1"), scope, config, endpoint)
        }
        suspend fun CoapClient.areAnswered(count: Int) =
            List(count) { runCatching { get("$server/time").code }.getOrNull() == CoapCode.CONTENT }
        try {
            withTimeout(60.seconds) {
                for (isRenewed in listOf(false, true)) {
                    val association = association()
                    val client = startClient(association)
                    waitUntilUp { client.ping(server) }
                    assertEquals(listOf(true), client.areAnswered(1))
                    if (isRenewed) {
                        association.renew()
                        assertEquals(listOf(true), client.areAnswered(1))
                    }
                    isCut.set(true)
                    assertFailsWith<CoapException> { client.get("$server/time") }
                    isCut.set(false)

                    val answered = client.areAnswered(9)
                    assertEquals(List(8) { true }, answered.drop(1), "renewed: $isRenewed, $answered")
                    client.close()

                    association.renew()
                    val other = startClient(association)
                    assertEquals(List(9) { true }, other.areAnswered(9), "a new client")
                    other.close()
                }
            }
        } catch (e: Throwable) {
            System.err.println("libcoap log:\n${Docker.logs(containers.last()).takeLast(20_000)}")
            throw e
        }
    }

    /** How often the server sent an R2: a 'kid context' in a response that is not the one of the request. */
    private fun runs(wire: List<CoapMessage>): Int = r2s(wire).size

    private fun r2s(wire: List<CoapMessage>): List<IndexedValue<ByteArray>> =
        wire.withIndex().mapNotNull { (at, message) ->
            val kidContext = if (message.isResponse) kidContextOf(message) else null
            if (kidContext == null) return@mapNotNull null
            val request = wire.take(at).last { it.isRequest && it.token.contentEquals(message.token) }
            if (kidContext.contentEquals(kidContextOf(request))) null else IndexedValue(at, kidContext)
        }

    private fun kidContextOf(message: CoapMessage): ByteArray? =
        message.options.oscore?.let { OscoreOptionValue.decode(it).kidContext }

    /** Appendix B.2 ran once in [wire], and the request after its R2 answered that; clears it. */
    private fun assertOneRun(wire: MutableList<CoapMessage>) {
        val (at, r2) = r2s(wire).single()
        val next = assertNotNull(kidContextOf(wire.drop(at).first { it.isRequest }))
        val id3 = assertNotNull(Rederivation.unwrap(next))
        val bareR2 = assertNotNull(Rederivation.unwrap(r2))
        assertContentEquals(bareR2, id3.copyOf(bareR2.size))
        wire.clear()
    }

    private class Counter : ObservableResource("counter") {
        private var value = 0

        override suspend fun handleGet(context: RequestContext): CoapResponse = CoapResponse.content("count ${value++}")
    }

    /** Each `coap-client` is a process that keeps nothing, so every call after the first is one after a restart. */
    @Test
    fun rfc8613AppendixB2LibcoapClientAgainstKcoapServer() = runBlocking {
        Docker.assumeLibcoap()
        writeConf("client.conf", sender = "11", recipient = "12")
        val rejected = CopyOnWriteArrayList<SecurityRejected.Reason>()
        val stored = CopyOnWriteArrayList<String>()
        val big = body(2_000)

        suspend fun startServer(counter: Counter, port: Int = 0): Pair<CoapServer, Int> {
            val transport = KtorUdpTransport.bind("127.0.0.1", port)
            val events = CoapEndpointConfig {
                eventListener = EndpointEventListener { if (it is SecurityRejected) rejected += it.reason }
            }
            val clients = ServerRederivation(listOf(parameters("12", "11")), crypto)
            val server = CoapServer(transport, scope, CoapServerConfig(security = OscoreServer(clients)), events) {
                resource("hello") { get { CoapResponse.content("hello over OSCORE") } }
                resource("big") { get { CoapResponse.content(big) } }
                resource("store") {
                    put {
                        stored += payloadAsText()
                        CoapResponse.changed()
                    }
                }
                add(counter)
            }
            return server to transport.localEndpoint.port
        }

        val (first, port) = startServer(Counter())
        val base = "coap://127.0.0.1:$port"
        val output = runClient("-m", "get", "-v", "7", "$base/hello")
        assertTrue("hello over OSCORE" in output, output)
        assertEquals("hello over OSCORE", runClient("-m", "get", "$base/hello").trim())
        assertEquals(big, runClient("-m", "get", "-b", "64", "$base/big").trim())
        first.endpoint.close()

        val counter = Counter()
        val (second, _) = startServer(counter, port)
        val upload = body(300)
        runClient("-m", "put", "-b", "64", "-e", upload, "$base/store")
        assertEquals(listOf(upload), stored.toList())
        scope.launch {
            while (isActive) {
                delay(500)
                counter.notifyObservers()
            }
        }
        val observed = runClient("-s", "3", "$base/counter")
        assertTrue(Regex("count \\d+").findAll(observed).count() >= 2, "notifications in: $observed")
        second.endpoint.close()

        assertEquals(setOf(SecurityRejected.Reason.FRESHNESS_CHALLENGE), rejected.toSet())
        assertEquals(5, rejected.size, "one 4.01 for each process")
    }

    private fun runClient(vararg args: String): String =
        Docker.client(confDir, "coap-client", "-E", "/conf/client.conf", "-B", "5", *args)

    private suspend fun waitUntilUp(ping: suspend () -> Unit) {
        repeat(50) {
            if (withTimeoutOrNull(1.seconds) { runCatching { ping() }.isSuccess } == true) return
            delay(100)
        }
        error("libcoap's server did not start")
    }

    private companion object {
        /** How a request ends that the server dropped, or answered with an error without OSCORE. */
        val UNANSWERED = listOf(CoapException.Reason.UNVERIFIED_RESPONSE, CoapException.Reason.RESPONSE_TIMEOUT)
    }
}
