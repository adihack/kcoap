package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.ktor.KtorUdpTransport
import java.io.File
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The OSCORE interop test specification of the CoRE WG (test-spec5, https://core-wg.github.io/oscore/test-spec5.html)
 * in both roles against libcoap v4.3.5b: what libcoap's `examples/oscore_testcases.sh` runs, with its server
 * `oscore-interop-server` and its contexts A to G. The numbers are the script's: 0 to 11 are exchanges that work, 12 to
 * 17 the errors of RFC 8613 §8.2 and §8.4, which the other libcoap tests of this module do not have.
 *
 * libcoap's server challenges the first request it gets (RFC 8613 Appendix B.1.2), so the first exchange of each client
 * test shows that too.
 */
class OscoreTestSpecInteropTest {
    private val crypto = DefaultCryptoBackend()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val conf: File = Files.createTempDirectory("kcoap-oscore-spec").toFile()
    private val containers = mutableListOf<String>()
    private val clients = mutableListOf<CoapClient>()

    @BeforeTest
    fun needsLibcoap() = Docker.assumeLibcoap()

    @AfterTest
    fun cleanUp() = runBlocking {
        clients.forEach { it.close() }
        containers.forEach(Docker::remove)
        scope.cancel()
        conf.deleteRecursively()
        Unit
    }

    // ---------------------------------------------------------------- kcoap as client

    @Test
    fun cases0To5And8To11AsClient() = runBlocking<Unit> {
        val server = startLibcoap("b_server.conf")
        val client = client(contextA())
        withTimeout(60.seconds) {
            // 0: a resource without OSCORE. 1: GET. 3: Uri-Query, and an ETag in the answer. 4: Accept and Max-Age.
            assertEquals("Hello World!", client(null).get("$server/oscore/hello/coap").payloadAsText())
            assertEquals("Hello World!", client.get("$server/oscore/hello/1").payloadAsText())
            val tagged = client.get("$server/oscore/hello/2?first=1")
            assertEquals("Hello World!", tagged.payloadAsText())
            assertEquals(listOf("2b"), tagged.options.etags.map { it.toHex() })
            val dated = client.get("$server/oscore/hello/3") { options { accept(ContentFormat.TEXT_PLAIN) } }
            assertEquals("Hello World!" to 5L, dated.payloadAsText() to dated.options.maxAge)
            assertEquals(ContentFormat.TEXT_PLAIN, dated.contentFormat)

            // 5: Observe of a resource that cannot be observed ends with the first response, which has no Observe.
            val single = client.observe("$server/oscore/hello/1").toList().single()
            assertEquals("Hello World!" to null, single.payloadAsText() to single.options.observe)

            // 8: POST. 9: PUT with If-Match. 10: PUT with If-None-Match, which the resource does not meet. 11: DELETE.
            val posted = client.post("$server/oscore/hello/6", byteArrayOf(0x4a), ContentFormat.TEXT_PLAIN)
            assertEquals(CoapCode.CHANGED to "J", posted.code to posted.payloadAsText())
            val put = client.put("$server/oscore/hello/7", byteArrayOf(0x7a), ContentFormat.TEXT_PLAIN) {
                options { ifMatch(byteArrayOf(0x7b)) }
            }
            assertEquals(CoapCode.CHANGED to "z", put.code to put.payloadAsText())
            val refused = client.put("$server/oscore/hello/7", byteArrayOf(0x8a.toByte()), ContentFormat.TEXT_PLAIN) {
                options { ifNoneMatch() }
            }
            assertEquals(CoapCode.PRECONDITION_FAILED, refused.code)
            assertEquals(CoapCode.DELETED, client.delete("$server/oscore/test").code)
        }
    }

    /** 2: the same as case 1 with an ID Context, which the client sends as `kid context` (RFC 8613 §5.1). */
    @Test
    fun case2AnIdContextAsClient() = runBlocking<Unit> {
        val server = startLibcoap("d_server.conf")
        withTimeout(60.seconds) {
            val client = client(contextA(idContext = ID_CONTEXT))
            assertEquals("Hello World!", client.get("$server/oscore/hello/1").payloadAsText())
        }
    }

    /** 6: an observation that the server ends with an error. 7: one that the client cancels. */
    @Test
    fun cases6And7ObserveAsClient() = runBlocking<Unit> {
        val server = startLibcoap("b_server.conf")
        val client = client(contextA())
        withTimeout(60.seconds) {
            val states = client.observe("$server/oscore/observe1").toList()
            assertEquals(listOf("one", "two", "Terminate Observe"), states.map { it.payloadAsText() })
            assertEquals(CoapCode.INTERNAL_SERVER_ERROR, states.last().code)

            val seen = mutableListOf<String>()
            withTimeoutOrNull(4.seconds) {
                client.observe("$server/oscore/observe2").collect { seen += it.payloadAsText() }
            }
            assertEquals(listOf("one", "two"), seen.take(2))
        }
    }

    /** 12: the server has no context for the client's kid (RFC 8613 §8.2 step 2). */
    @Test
    fun case12AnUnknownContextAsClient() = runBlocking<Unit> {
        val uri = "${startLibcoap("b_server.conf")}/oscore/hello/1"
        assertRefused(CoapCode.UNAUTHORIZED, "Security context not found", contextA(sender = "010101"), uri)
    }

    /** 13: the client's Sender Key is not the server's Recipient Key (RFC 8613 §8.2 step 6). */
    @Test
    fun case13AWrongSenderKeyAsClient() = runBlocking<Unit> {
        val uri = "${startLibcoap("b_server.conf")}/oscore/hello/1"
        assertRefused(CoapCode.BAD_REQUEST, "Decryption failed", contextA(crypto = BrokenKey(crypto, 0)), uri)
    }

    /** 14: the client's Recipient Key is not the server's Sender Key, so no response verifies (RFC 8613 §8.4). */
    @Test
    fun case14AWrongRecipientKeyAsClient() = runBlocking<Unit> {
        val server = startLibcoap("b_server.conf")
        val received = CopyOnWriteArrayList<CoapMessage>()
        val recorder = object : MessageInterceptor {
            override fun onReceive(from: Endpoint, message: CoapMessage) = message.also { received += it }
        }
        val endpoint = CoapEndpointConfig { interceptors = listOf(recorder) }
        val client = client(contextA(crypto = BrokenKey(crypto, 1)), endpoint)
        // A protected response came, and nothing is handed on, not as an answer and not as an error.
        assertNull(withTimeoutOrNull(3.seconds) { client.get("$server/oscore/hello/1") })
        assertTrue(received.any { it.isResponse && it.options.oscore != null }, "$received")
    }

    /** 15: a client that uses a Partial IV a second time (RFC 8613 §8.2 step 3). */
    @Test
    fun case15AReplayAsClient() = runBlocking<Unit> {
        val uri = "${startLibcoap("b_server.conf")}/oscore/hello/1"
        // libcoap challenges Partial IV 0 (Appendix B.1.2) and serves 1.
        withTimeout(60.seconds) { assertEquals(CoapCode.CONTENT, client(contextA()).get(uri).code) }
        val again = restoredContext(parameters("", "01", idContext = null), crypto, persisted = 1)
        assertRefused(CoapCode.UNAUTHORIZED, "Replay detected", again, uri)
    }

    /** 16: an OSCORE request to a server without OSCORE. 17: a request without it to a resource that requires it. */
    @Test
    fun cases16And17AsClient() = runBlocking<Unit> {
        val server = startLibcoap(null)
        assertRefused(CoapCode.BAD_OPTION, null, contextA(), "$server/oscore/hello/coap")
        withTimeout(60.seconds) {
            assertEquals(CoapCode.UNAUTHORIZED, client(null).get("$server/oscore/hello/1").code)
        }
    }

    // ---------------------------------------------------------------- kcoap as server

    @Test
    fun cases0To5And8To11AsServer() = runBlocking<Unit> {
        val base = startKcoap(contextB())
        assertPrints("Hello World!", coapClient(null, "$base/oscore/hello/coap"))
        assertPrints("Hello World!", coapClient("a_client.conf", "$base/oscore/hello/1"))
        val tagged = coapClient("a_client.conf", "$base/oscore/hello/2?first=1")
        assertPrints("Hello World!", tagged)
        assertContains(tagged, "ETag:0x2b")
        val dated = coapClient("a_client.conf", "-A", "0", "$base/oscore/hello/3")
        assertPrints("Hello World!", dated)
        assertContains(dated, "Max-Age:5")
        assertPrints("Hello World!", coapClient("a_client.conf", "-s", "2", "$base/oscore/hello/1"))

        assertPrints("J", coapClient("a_client.conf", "-m", "post", "-e", "%4a", "-t", "0", "$base/oscore/hello/6"))
        val put = arrayOf("-m", "put", "-t", "0", "-e")
        assertPrints("z", coapClient("a_client.conf", *put, "%7a", "-O", "1,0x7b", "$base/oscore/hello/7"))
        val refused = coapClient("a_client.conf", *put, "%8a", "-O", "5", "$base/oscore/hello/7")
        assertAnswered("4.12", null, refused)
        assertAnswered("2.02", null, coapClient("a_client.conf", "-m", "delete", "$base/oscore/test"))
    }

    @Test
    fun case2AnIdContextAsServer() = runBlocking<Unit> {
        val base = startKcoap(contextB(idContext = ID_CONTEXT))
        assertPrints("Hello World!", coapClient("c_client.conf", "$base/oscore/hello/1"))
    }

    @Test
    fun cases6And7ObserveAsServer() = runBlocking<Unit> {
        val base = startKcoap(contextB())
        val ended = coapClient("a_client.conf", "-s", "4", "$base/oscore/observe1")
        for (line in listOf("one", "two")) assertPrints(line, ended)
        assertAnswered("5.00", "Terminate Observe", ended)
        val cancelled = coapClient("a_client.conf", "-s", "2", "$base/oscore/observe2")
        for (line in listOf("one", "two")) assertPrints(line, cancelled)
    }

    /** 12, 13 and 15: kcoap's server tells libcoap's client the errors of RFC 8613 §8.2 with their diagnostics. */
    @Test
    fun cases12And13And15AsServer() = runBlocking<Unit> {
        val base = startKcoap(contextB())
        assertAnswered("4.01", "Security context not found", coapClient("e_client.conf", "$base/oscore/hello/1"))
        assertAnswered("4.00", "Decryption failed", coapClient("f_client.conf", "$base/oscore/hello/1"))
        assertPrints("Hello World!", coapClient("a_client.conf", "$base/oscore/hello/1", keepsSequence = false))
        // Without its file of sequence numbers libcoap starts again at 0.
        val replayed = coapClient("a_client.conf", "$base/oscore/hello/1", keepsSequence = false)
        assertAnswered("4.01", "Replay detected", replayed)
    }

    /** 14: libcoap's client cannot decrypt the response of kcoap's server, which served the request. */
    @Test
    fun case14AWrongRecipientKeyAsServer() = runBlocking<Unit> {
        val base = startKcoap(contextB())
        val output = coapClient("g_client.conf", "$base/oscore/hello/1")
        assertContains(output, "OSCORE: Decryption Failure")
        assertFalse("Hello World!" in output.lines(), output)
    }

    /**
     * 16: OSCORE is an unrecognized critical option for a server without it, so 4.02 (RFC 7252 §5.4.1). 17: a request
     * without OSCORE to a resource that requires it.
     */
    @Test
    fun cases16And17AsServer() = runBlocking<Unit> {
        assertAnswered("4.02", null, coapClient("e_client.conf", "${startKcoap(null)}/oscore/hello/coap"))
        assertAnswered("4.01", null, coapClient(null, "${startKcoap(contextB())}/oscore/hello/1"))
    }

    // ---------------------------------------------------------------- set-up

    /** The client contexts of the specification: A, and what the parameters change in it. */
    private suspend fun contextA(
        sender: String = "",
        idContext: String? = null,
        crypto: CryptoBackend = this.crypto,
    ): SecurityContext = ephemeralContext(parameters(sender, "01", idContext), crypto)

    /** The server's context B, or D with an ID Context. */
    private suspend fun contextB(idContext: String? = null): SecurityContext =
        ephemeralContext(parameters("01", "", idContext), crypto)

    private fun parameters(sender: String, recipient: String, idContext: String?) = SecurityContextParameters(
        "0102030405060708090a0b0c0d0e0f10".hexToBytes(),
        sender.hexToBytes(),
        recipient.hexToBytes(),
        masterSalt = "9e7ca92223786340".hexToBytes(),
        idContext = idContext?.hexToBytes(),
        includeIdContext = idContext != null,
    )

    /** Breaks the Sender Key (0) or the Recipient Key (1) of the context it derives, as libcoap's `break_sender_key` does. */
    private class BrokenKey(private val crypto: CryptoBackend, private val which: Int) : CryptoBackend by crypto {
        private var keys = 0

        override suspend fun aead(algorithm: AeadAlgorithm, key: ByteArray): Aead {
            val isBroken = keys++ == which
            return crypto.aead(algorithm, if (isBroken) key.copyOf().also { it[0] = (it[0] + 1).toByte() } else key)
        }
    }

    /** libcoap's interop server with its context [file], or without OSCORE, and its URI. */
    private suspend fun startLibcoap(file: String?): String {
        val port = freePort()
        val security = if (file == null) emptyArray() else arrayOf("-E", "$CONTEXTS/$file")
        val command = arrayOf("oscore-interop-server", "-A", "127.0.0.1", "-p", "$port", "-v", "7", *security)
        containers += Docker.server(conf, *command)
        val server = "coap://127.0.0.1:$port"
        val probe = client(null)
        withTimeout(30.seconds) {
            suspend fun answers() =
                withTimeoutOrNull(300.milliseconds) { runCatching { probe.ping(server) }.getOrNull() }
            while (answers() != true) delay(50.milliseconds)
        }
        return server
    }

    private suspend fun client(
        context: SecurityContext?,
        endpoint: CoapEndpointConfig = CoapEndpointConfig.Default,
    ): CoapClient {
        val config = CoapClientConfig { security = context?.let { OscoreClient(it) } }
        return CoapClient(KtorUdpTransport.bind("127.0.0.1"), scope, config, endpoint).also { clients += it }
    }

    /** A GET of [uri] with [context] ends with the unprotected error [code], which the client marks as unverified. */
    private suspend fun assertRefused(code: CoapCode, diagnostic: String?, context: SecurityContext, uri: String) {
        val failure = assertFailsWith<CoapException> { withTimeout(60.seconds) { client(context).get(uri) } }
        assertEquals(CoapException.Reason.UNVERIFIED_RESPONSE, failure.reason)
        val response = assertNotNull(failure.response)
        assertEquals(code, response.code)
        if (diagnostic != null) assertEquals(diagnostic, response.payloadAsText())
    }

    /** The specification's resources on a kcoap server with [context], or without OSCORE, and its URI. */
    private suspend fun startKcoap(context: SecurityContext?): String {
        val transport = KtorUdpTransport.bind("127.0.0.1")
        val security = context?.let { OscoreServer(InMemoryContextRepository().apply { add(it) }) }
        val observable = mutableListOf<ObservableResource>()
        CoapServer(transport, scope, CoapServerConfig(security = security)) {
            resource("oscore") {
                resource("hello") {
                    hello("coap", AccessPolicy.Public)
                    hello("1")
                    hello("2") { etag(byteArrayOf(0x2b)) }
                    hello("3") { maxAge(5) }
                    resource("6") { post { CoapResponse(CoapCode.CHANGED, payload = payload) } }
                    resource("7") {
                        recognize(CoapOptions.IF_MATCH.number, CoapOptions.IF_NONE_MATCH.number)
                        put {
                            val isMatch = options.ifMatch.all { it.contentEquals(byteArrayOf(0x7b)) }
                            if (isMatch && !options.ifNoneMatch) {
                                CoapResponse(CoapCode.CHANGED, payload = payload)
                            } else {
                                CoapResponse.error(CoapCode.PRECONDITION_FAILED)
                            }
                        }
                    }
                }
                observable += counting("observe1") { count ->
                    if (count <= NUMBERS.size) {
                        CoapResponse.content(NUMBERS[count - 1])
                    } else {
                        CoapResponse.error(CoapCode.INTERNAL_SERVER_ERROR, "Terminate Observe")
                    }
                }
                observable += counting("observe2") { count ->
                    CoapResponse.content(NUMBERS[(count - 1).coerceAtMost(1)])
                }
                resource("test") { delete { CoapResponse.deleted() } }
            }
        }
        scope.launch {
            while (isActive) {
                delay(500.milliseconds)
                observable.forEach { it.notifyObservers() }
            }
        }
        return "coap://127.0.0.1:${transport.localEndpoint.port}"
    }

    private fun ResourceBuilder.hello(
        name: String,
        policy: AccessPolicy? = null,
        configure: OptionSet.Builder.() -> Unit = {},
    ) {
        resource(name) {
            if (policy != null) access = policy
            get { CoapResponse.content("Hello World!").withOptions(configure) }
        }
    }

    /** An observable resource whose handler gets the number of its run, from 1. */
    private fun ResourceBuilder.counting(name: String, state: (Int) -> CoapResponse): ObservableResource {
        val runs = AtomicInteger()
        return resource(name) {
            observable()
            get { state(runs.incrementAndGet()) }
        }
    }

    /** Runs libcoap's client with its context [file], or without OSCORE, and returns all that it printed. */
    private fun coapClient(file: String?, vararg arguments: String, keepsSequence: Boolean = true): String {
        val sequence = if (keepsSequence) ",/conf/client.seq" else ""
        val security = if (file == null) emptyArray() else arrayOf("-E", "$CONTEXTS/$file$sequence")
        return Docker.client(conf, "coap-client", "-w", "-v", "7", "-B", "10", *security, *arguments)
    }

    /**
     * libcoap logged a response with [code], and with [diagnostic] unless that is null. It logs a protected one as
     * decrypted; what it prints of an error goes to standard output and standard error, in any order.
     */
    private fun assertAnswered(code: String, diagnostic: String?, output: String) {
        val text = if (diagnostic == null) "" else ".* :: '$diagnostic'"
        assertTrue(Regex(" c:${Regex.escape(code)} $text").containsMatchIn(output), "no $code $diagnostic in:\n$output")
    }

    /** The bodies stand on lines of their own among libcoap's log (`-w`). */
    private fun assertPrints(line: String, output: String) =
        assertTrue(line in output.lines(), "no line '$line' in:\n$output")

    private fun freePort(): Int = DatagramSocket(0, InetAddress.getByName("127.0.0.1")).use { it.localPort }

    private companion object {
        /** Where the image has the contexts of the specification. */
        const val CONTEXTS = "/usr/local/share/oscore-interop"
        const val ID_CONTEXT = "37cbf3210017a2d3"
        val NUMBERS = listOf("one", "two")
    }
}
