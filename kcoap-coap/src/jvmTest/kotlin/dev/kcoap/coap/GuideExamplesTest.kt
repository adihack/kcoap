package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.EndpointResolver
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.client.RetryAfter
import dev.kcoap.coap.client.observeWithRetry
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapResource
import dev.kcoap.coap.server.CoapResponseException
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ForwardProxy
import dev.kcoap.coap.server.ForwardProxyConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.ProxyTargets
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.RequestFreshness
import dev.kcoap.coap.server.ResourceAttributes
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.CoapException.Reason
import dev.kcoap.coap.stack.CombinedTransport
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEventListener
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.coap.stack.TransmissionParameters
import dev.kcoap.coap.stack.plus
import dev.kcoap.testkit.InMemoryConnections
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.SessionEndReason
import dev.kcoap.transport.ktor.DnsEndpointResolver
import dev.kcoap.transport.ktor.KtorTcpConnector
import dev.kcoap.transport.ktor.KtorTcpListener
import dev.kcoap.transport.ktor.KtorUdpTransport
import dev.kcoap.transport.ktor.websocket.KtorWebSocketConnector
import dev.kcoap.transport.ktor.websocket.server.KtorWebSocketListener
import io.ktor.server.cio.CIO
import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.net.DatagramSocket
import java.net.ServerSocket
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.outputStream
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

/** The examples of `docs/guide-client-server.md`, compiled and run; ports are free ones instead of 5683. */
class GuideExamplesTest {
    private val output = mutableListOf<String>()
    private fun println(line: Any?) {
        output += line.toString()
    }

    private fun freePort(): Int = DatagramSocket(0).use { it.localPort }

    // ---------------------------------------------------------------- as in the guide

    suspend fun startServer(scope: CoroutineScope, port: Int): CoapServer {
        val clock = object : ObservableResource("time") {
            override val attributes = ResourceAttributes(resourceTypes = listOf("ticks"), title = "Clock")
            override suspend fun handleGet(context: RequestContext) =
                CoapResponse.content(Clock.System.now().toString()).withOptions { maxAge(1) }
        }
        var stored = "nothing yet"
        val server = CoapServer(KtorUdpTransport.bind("127.0.0.1", port), scope) {
            resource("hello") {
                attributes = ResourceAttributes(title = "Greeting")
                get { CoapResponse.content("Hello, $peer") }
            }
            resource("store") {
                get { CoapResponse.content(stored) }
                put {
                    stored = payloadAsText()
                    CoapResponse.changed()
                }
            }
            resource("slow") {
                get {
                    delay(2.seconds) // an Empty ACK goes out after 1 s; the response follows separately
                    CoapResponse.content("finally")
                }
            }
            add(clock)
        }
        scope.launch {
            while (isActive) {
                delay(1.seconds)
                clock.notifyObservers()
            }
        }
        return server
    }

    suspend fun useServer(scope: CoroutineScope, port: Int) {
        val client = CoapClient(KtorUdpTransport.bind("127.0.0.1"), scope)
        val server = "coap://127.0.0.1:$port"

        println(client.get("$server/hello").payloadAsText())
        client.put("$server/store", "on".encodeToByteArray(), ContentFormat.TEXT_PLAIN)
        println(client.get("$server/store") { accept(ContentFormat.TEXT_PLAIN) }.payloadAsText())
        println(client.get("$server/slow").payloadAsText())

        val links = client.discover(server, "rt=ticks")
        println(links.map { it.target })

        client.observe("$server/time").take(3).collect { println("time: ${it.payloadAsText()}") }
        client.close()
    }

    suspend fun peer(scope: CoroutineScope, port: Int): Pair<CoapClient, CoapServer> {
        val endpoint = CoapEndpoint(KtorUdpTransport.bind("127.0.0.1", port), scope)
        val server = CoapServer(endpoint) { resource("status") { get { CoapResponse.content("ok") } } }
        return CoapClient(endpoint) to server
    }

    val config = CoapEndpointConfig {
        parameters = TransmissionParameters(ackTimeout = 3.seconds, maxRetransmit = 6)
        separateResponseDelay = 500.milliseconds
        interceptors = listOf(object : MessageInterceptor {
            override fun onSend(to: Endpoint, message: CoapMessage) = message.also { println("-> $to $it") }
            override fun onReceive(from: Endpoint, message: CoapMessage) = message.also { println("<- $from $it") }
        })
        eventListener = EndpointEventListener { event -> if (event is EndpointEvent.Retransmitted) println(event) }
    }

    suspend fun reliableServer(scope: CoroutineScope, tcpPort: Int, webSocketPort: Int): CoapServer {
        val listeners = listOf(
            KtorTcpListener.bind("127.0.0.1", tcpPort), // coap+tcp
            KtorWebSocketListener.start(CIO, "127.0.0.1", webSocketPort), // coap+ws, at /.well-known/coap
        )
        return CoapServer(listeners, scope) {
            resource("hello") { get { CoapResponse.content("Hello over ${peer::class.simpleName}") } }
        }
    }

    suspend fun reliableClient(scope: CoroutineScope, tcpPort: Int, webSocketPort: Int) {
        val client = CoapClient(listOf(KtorTcpConnector(), KtorWebSocketConnector()), scope)
        println(client.get("coap+tcp://127.0.0.1:$tcpPort/hello").payloadAsText())
        println(client.get("coap+ws://127.0.0.1:$webSocketPort/hello").payloadAsText())
        println(client.ping("coap+tcp://127.0.0.1:$tcpPort"))
        client.close()
    }

    suspend fun serverForAPage(scope: CoroutineScope, port: Int): CoapServer {
        val pages = listOf("https://app.example", "http://localhost:3000") // scheme, host and port
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", port, allowedOrigins = pages)
        return CoapServer(listOf(listener), scope) { resource("hello") { get { CoapResponse.content("Hello") } } }
    }

    /** What the application has: packets to and from devices, and the news that one of them is out of reach. */
    interface Radio {
        class News(val device: String, val packet: ByteArray?)

        suspend fun news(): News // fails when the radio is off
        suspend fun write(device: String, packet: ByteArray)
        fun packetSize(device: String): Int // as agreed with the device
        fun stop()
    }

    class RadioTransport(private val radio: Radio) : DatagramTransport {
        override val maxDatagramSize: Int = 128 // what every device takes

        override fun maxDatagramSize(to: Endpoint): Int =
            if (to is Endpoint.Opaque) radio.packetSize(to.address) else maxDatagramSize

        override suspend fun send(to: Endpoint, datagram: ByteArray) {
            require(to is Endpoint.Opaque) { "$to is not reached by radio" }
            radio.write(to.address, datagram)
        }

        override suspend fun receive(): DatagramEvent {
            val news = radio.news()
            val device = Endpoint.Opaque("radio", news.device)
            return news.packet?.let { DatagramEvent.Received(device, it) }
                ?: DatagramEvent.SessionEnded(device, SessionEndReason.TIMEOUT)
        }

        override suspend fun close() = radio.stop()
    }

    /** One server for the devices on the network and those on the radio. */
    suspend fun hub(scope: CoroutineScope, port: Int, radio: Radio): CoapServer {
        val udp = KtorUdpTransport.bind("127.0.0.1", port)
        val transport = CombinedTransport(udp, links = mapOf("radio" to RadioTransport(radio)))
        return CoapServer(transport, scope) { resource("time") { get { CoapResponse.content("12:00") } } }
    }

    /** A client for `coap://lamp-7/…`, where the host is the name of a device. */
    fun radioClient(scope: CoroutineScope, radio: Radio): CoapClient {
        val config = CoapClientConfig { resolver = EndpointResolver { uri -> Endpoint.Opaque("radio", uri.host) } }
        return CoapClient(RadioTransport(radio), scope, config)
    }

    suspend fun gateway(scope: CoroutineScope, port: Int, device: String): CoapServer {
        val proxy = ForwardProxy(
            addresses = listOf(CoapUri.parse("coap+ws://127.0.0.1:$port")), // all that clients may use
            policy = ProxyTargets {
                network("10.20.0.0/16") // the devices in this network, on port 5683
                except("10.20.0.1") // but not the router
                server("coap://boiler.example.org", within = "10.30.0.0/16") // one by its name, only in that network
                server(device) // one by its address, such as "coap://192.0.2.7:5684"
            },
            upstream = CoapEndpoint(KtorUdpTransport.bind(), scope), // yours to close, after the server
            config = ForwardProxyConfig { resolver = DnsEndpointResolver() }, // only for targets with names
        )
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", port)
        return CoapServer(listOf(listener), scope, CoapServerConfig(proxy = proxy)) {
            resource("status") { get { CoapResponse.content("up") } } // resources of its own, as in any server
        }
    }

    suspend fun readThroughGateway(scope: CoroutineScope, port: Int, device: String): String {
        val config = CoapClientConfig { proxy = CoapUri.parse("coap+ws://127.0.0.1:$port") }
        val client = CoapClient(listOf(KtorWebSocketConnector()), scope, config)
        val temperature = client.get("$device/temperature").payloadAsText()
        client.close()
        return temperature
    }

    /** A file as a body. Keep it open: a device may ask for a block again long after it got the last one. */
    fun fileBody(file: FileChannel) = BodySource(file.size()) { offset, length ->
        withContext(Dispatchers.IO) {
            val bytes = ByteBuffer.allocate(length)
            while (bytes.hasRemaining() && file.read(bytes, offset + bytes.position()) > 0) Unit
            bytes.array()
        }
    }

    /** One image for any number of devices, and logs of up to 100 MiB from each. */
    fun ResourceBuilder.maintenance(image: BodySource, version: ByteArray, logs: Path) {
        resource("firmware") {
            get { CoapResponse.content(image, etag = version, contentFormat = ContentFormat.OCTET_STREAM) }
        }
        resource("log") {
            putStreamed(maxSize = 100L shl 20) { pieces ->
                val upload = Files.createTempFile(logs, "log", ".part")
                try {
                    upload.outputStream().use { file -> pieces.collect { file.write(it) } }
                    Files.move(upload, logs.resolve("latest.log"), StandardCopyOption.REPLACE_EXISTING)
                } finally {
                    Files.deleteIfExists(upload) // the client went away
                }
                CoapResponse.changed()
            }
        }
    }

    suspend fun maintain(client: CoapClient, server: String, log: BodySource, target: OutputStream) {
        val answer = client.put("$server/log", log, ContentFormat.OCTET_STREAM)
        check(answer.isSuccess) { "No log taken: ${answer.code}" }
        client.download("$server/firmware") { response ->
            check(response.isSuccess) { "No firmware: ${response.toResponse().payloadAsText()}" }
            println("${response.size} bytes to come")
            response.body.collect { target.write(it) }
        }
    }

    val reliableConfig = CoapEndpointConfig {
        reliable = ReliableTransportConfig(
            maxMessageSize = 64 * 1024 + 512, // announced in the CSM; BERT blocks of up to 64 KiB, 63 KiB under OSCORE
            idleTimeout = 2.minutes, // release connections this side opened after 2 idle minutes
            keepAliveInterval = 30.seconds, // Ping a quiet connection; abort it if nothing answers
        )
    }

    suspend fun qBlockServer(scope: CoroutineScope, port: Int): CoapServer {
        val big = ByteArray(20_000) { (it % 251).toByte() }
        var stored = ByteArray(0)
        val config = CoapServerConfig(qBlock = QBlockServerConfig(isEnabled = true)) // off by default
        return CoapServer(KtorUdpTransport.bind("127.0.0.1", port), scope, config) {
            resource("big") { get { CoapResponse.content(big, ContentFormat.OCTET_STREAM) } }
            resource("upload") {
                put {
                    stored = payload
                    CoapResponse.changed()
                }
                get { CoapResponse.content(stored, ContentFormat.OCTET_STREAM) }
            }
        }
    }

    suspend fun qBlockClient(scope: CoroutineScope, port: Int) {
        val config = CoapClientConfig { qBlock = QBlockClientConfig(mode = QBlockMode.PROBE) } // OFF by default
        val client = CoapClient(KtorUdpTransport.bind("127.0.0.1"), scope, config)
        val server = "coap://127.0.0.1:$port"
        // Non-confirmable requests get Non-confirmable bursts; Confirmable ones go block by block.
        val body = client.get("$server/big") { nonConfirmable() }.payload
        client.put("$server/upload", body) { nonConfirmable() }
        println("${body.size} bytes down and up")
        client.close()
    }

    @Test
    fun overConnections() = runTest {
        val connections = InMemoryConnections()
        val config = CoapEndpointConfig { timeSource = testScheduler.timeSource }
        CoapServer(listOf(connections.listen(5683)), backgroundScope, endpointConfig = config) {
            resource("hello") { get { CoapResponse.content("Hello") } }
        }
        val client = CoapClient(listOf(connections.connector), backgroundScope, endpointConfig = config)
        assertEquals("Hello", client.get("coap+tcp://127.0.0.1:5683/hello").payloadAsText())
    }

    @Test
    fun greets() = runTest {
        val network = InMemoryNetwork(backgroundScope, Random(1))
        network.conditions = LinkConditions(lossRate = 0.3, duplicationRate = 0.1)
        val config = CoapEndpointConfig { timeSource = testScheduler.timeSource }
        val serverTransport = network.attach()
        CoapServer(serverTransport, backgroundScope, endpointConfig = config) {
            resource("hello") { get { CoapResponse.content("Hello") } }
        }
        val client = CoapClient(network.attach(), backgroundScope, endpointConfig = config)
        val address = serverTransport.localEndpoint
        assertEquals("Hello", client.get("coap://${address.host}:${address.port}/hello").payloadAsText())
    }

    @Test
    fun observingForGoodOutlivesTheServer() = runTest {
        val network = InMemoryNetwork(backgroundScope)
        val config = CoapEndpointConfig { timeSource = testScheduler.timeSource }
        val address = Endpoint.Udp("192.0.2.1", 5683)
        suspend fun serve(state: String): CoapServer {
            val transport = network.attach(address)
            return CoapServer(transport, backgroundScope, endpointConfig = config) {
                resource("state") {
                    observable()
                    get { CoapResponse.content(state) }
                }
            }
        }
        val first = serve("before")
        val client = CoapClient(network.attach(), backgroundScope, endpointConfig = config)
        val states = Channel<String>(Channel.UNLIMITED)
        val job = backgroundScope.launch {
            val failure = assertFailsWith<CoapException> {
                val request = CoapRequest(CoapCode.GET, CoapUri.parse("coap://192.0.2.1/state"))
                client.observeWithRetry(request).collect { states.send(it.payloadAsText()) }
            }
            assertEquals(Reason.CLOSED, failure.reason)
        }
        assertEquals("before", states.receive())
        first.close()
        val second = serve("after")
        assertEquals("after", withTimeout(80.seconds) { states.receive() })
        // Where the client itself is over, so is the flow.
        client.close()
        withTimeout(70.seconds) { job.join() }
        second.close()
    }

    val limits = CoapEndpointConfig {
        maxDeduplicationEntries = 5_000
        maxDeduplicationEntriesPerPeer = 500
        maxReservedMessageIds = 20_000
        maxExchanges = 1_024
        eventListener = EndpointEventListener { event ->
            if (event is EndpointEvent.LimitReached) println("refused for ${event.peer}: ${event.limit}")
        }
    }

    /** The application's policy behind the guide's 4.29 example; here every second request is one too many. */
    class Limiter {
        private var count = 0

        fun tooOften(peer: Endpoint): Boolean = ++count % 2 == 0
    }

    fun ResourceBuilder.readings(limiter: Limiter) = resource("reading") {
        get {
            if (limiter.tooOften(peer)) CoapResponse.tooManyRequests(30.seconds, "one reading every 30 s")
            else CoapResponse.content("21.5")
        }
    }

    suspend fun readPolitely(client: CoapClient, uri: String): CoapResponse =
        RetryAfter(maxWait = 1.minutes).request(client, CoapRequest(CoapCode.GET, CoapUri.parse(uri)))

    class Inventory(private val items: Map<Int, String>) {
        fun find(id: Int): String =
            items[id] ?: throw CoapResponseException(CoapResponse.error(CoapCode.NOT_FOUND, "no item $id"))
    }

    fun ResourceBuilder.items(inventory: Inventory) = resource("items") {
        get {
            val id = query.singleOrNull()?.toIntOrNull()
                ?: throw CoapResponseException(CoapResponse.error(CoapCode.BAD_REQUEST, "which item?"))
            CoapResponse.content(inventory.find(id))
        }
    }

    val monitoring = CoapEndpointConfig {
        eventListener = EndpointEventListener { event ->
            if (event is EndpointEvent.RequestCompleted) {
                println("${event.method} ${event.resourcePath} -> ${event.responseCode} in ${event.duration}")
            }
        } + EndpointEventListener { event ->
            when (event) {
                is EndpointEvent.SecurityRejected -> println("security: ${event.reason} ${event.responseCode}")
                is EndpointEvent.ResponseRejected -> println("rejected a response: ${event.reason}")
                is EndpointEvent.MessageRejected -> println("rejected a message: ${event.reason}")
                else -> Unit
            }
        }
    }

    val caching = CoapClientConfig { responseCache = ResponseCacheConfig(maxEntries = 100) } // off by default

    suspend fun readForecast(client: CoapClient, uri: String) {
        println(client.get(uri).payloadAsText()) // asks the server
        println(client.get(uri).payloadAsText()) // still fresh: from the cache, without a message
        println(client.get(uri) { bypassesCache = true }.payloadAsText()) // asks the server all the same
        client.clearCache() // forgets everything
    }

    fun ResourceBuilder.forecast(read: () -> String) = resource("forecast") {
        get {
            val text = read()
            CoapResponse.content(text).withOptions { maxAge(600).etag(etagOf(text.encodeToByteArray())) }
        }
    }

    fun report(server: CoapServer) {
        println(server.endpoint.stats())
        println(server.stats())
    }

    class Door {
        var isLocked = true
    }

    fun ResourceBuilder.lock(door: Door) = resource("lock") {
        freshness = RequestFreshness(within = 30.seconds)
        get { CoapResponse.content(if (door.isLocked) "locked" else "open") }
        put {
            door.isLocked = payloadAsText() == "locked"
            CoapResponse.changed()
        }
    }

    // ---------------------------------------------------------------- running them

    @Test
    fun theErrorAndMonitoringExamplesWork() = runTest {
        val network = InMemoryNetwork(backgroundScope)
        val config = monitoring.toBuilder().apply { timeSource = testScheduler.timeSource }.build()
        val serverTransport = network.attach()
        val server = CoapServer(serverTransport, backgroundScope, endpointConfig = config) { items(Inventory(mapOf(1 to "lamp"))) }
        val client = CoapClient(network.attach(), backgroundScope)
        val uri = "coap://${serverTransport.localEndpoint.host}:${serverTransport.localEndpoint.port}/items"

        assertEquals("lamp", client.get("$uri?1").payloadAsText())
        val missing = client.get("$uri?7")
        assertEquals(CoapCode.NOT_FOUND to "no item 7", missing.code to missing.payloadAsText())
        assertEquals(CoapCode.BAD_REQUEST, client.get(uri).code)
        report(server)

        assertEquals(
            listOf(
                "0.01 GET /items -> 2.05 Content in 0s",
                "0.01 GET /items -> 4.04 Not Found in 0s",
                "0.01 GET /items -> 4.00 Bad Request in 0s",
            ),
            output.take(3),
        )
        assertTrue(output[3].startsWith("EndpointStats(exchanges=0, runningHandlers="), output[3])
        assertTrue(output[4].startsWith("ServerStats(observers=0"), output[4])
    }

    @Test
    fun theCachingExampleWorks() = runTest {
        val network = InMemoryNetwork(backgroundScope)
        val config = CoapEndpointConfig { timeSource = testScheduler.timeSource }
        val serverTransport = network.attach()
        var reads = 0
        val server = CoapServer(serverTransport, backgroundScope, endpointConfig = config) { forecast { "rain ${++reads}" } }
        val client = CoapClient(network.attach(), backgroundScope, caching, config)
        val uri = "coap://${serverTransport.localEndpoint.host}:${serverTransport.localEndpoint.port}/forecast"

        readForecast(client, uri)
        assertEquals(listOf("rain 1", "rain 1", "rain 2"), output)

        assertEquals("rain 3", client.get(uri).payloadAsText(), "nothing is left after clearCache")
        client.close()
        server.close()
    }

    @Test
    fun theLimitsExamplesWork() = runTest {
        val network = InMemoryNetwork(backgroundScope)
        val config = limits.toBuilder().apply { timeSource = testScheduler.timeSource }.build()
        assertEquals(500, config.maxDeduplicationEntriesPerPeer)
        val serverTransport = network.attach()
        CoapServer(serverTransport, backgroundScope, endpointConfig = config) { readings(Limiter()) }
        val client = CoapClient(network.attach(), backgroundScope, endpointConfig = config)
        val uri = "coap://${serverTransport.localEndpoint.host}:${serverTransport.localEndpoint.port}/reading"

        assertEquals("21.5", readPolitely(client, uri).payloadAsText())
        val start = testScheduler.currentTime
        // The second request gets 4.29 with Max-Age 30; the third, 30 seconds later, is served.
        assertEquals("21.5", readPolitely(client, uri).payloadAsText())
        assertTrue(testScheduler.currentTime - start >= 30_000)
    }

    @Test
    fun theFreshnessExampleWorks() = runTest {
        val fixture = StackFixture(this)
        val door = Door()
        val server = fixture.server(CoapServerConfig(security = ServerSide())) { lock(door) }
        val client = fixture.client(CoapClientConfig { security = ClientSide() })

        client.put(fixture.uri(server, "/lock"), "open".encodeToByteArray())

        assertEquals(false, door.isLocked)
        assertEquals(2, fixture.sentBy(client.endpoint).count { it.isRequest }, "one round trip more")
        assertEquals("open", client.get(fixture.uri(server, "/lock")).payloadAsText())
        assertEquals(3, fixture.sentBy(client.endpoint).count { it.isRequest }, "but none for a GET")
    }

    @Test
    fun theServerAndClientExamplesWork() = runBlocking(Dispatchers.IO) {
        val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        try {
            withTimeout(30.seconds) {
                val port = freePort()
                val server = startServer(scope, port)
                useServer(scope, port)
                server.close()
            }
            assertEquals("Hello, Udp(host=127.0.0.1", output[0].substringBefore(", port="))
            assertEquals(listOf("on", "finally", "[/time]"), output.subList(1, 4))
            assertEquals(3, output.count { it.startsWith("time: ") })
        } finally {
            scope.cancel()
        }
    }

    /** A client that is no browser needs no place on the list. HandshakeOriginTest shows what becomes of pages. */
    @Test
    fun theServerForAPageServesOtherClientsToo() = runBlocking(Dispatchers.IO) {
        val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        try {
            withTimeout(30.seconds) {
                val port = ServerSocket(0).use { it.localPort }
                val server = serverForAPage(scope, port)
                val client = CoapClient(listOf(KtorWebSocketConnector()), scope)
                assertEquals("Hello", client.get("coap+ws://127.0.0.1:$port/hello").payloadAsText())
                client.close()
                server.close()
            }
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun theTcpAndWebSocketExamplesWork() = runBlocking(Dispatchers.IO) {
        val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        try {
            withTimeout(30.seconds) {
                val tcpPort = ServerSocket(0).use { it.localPort }
                val webSocketPort = ServerSocket(0).use { it.localPort }
                val server = reliableServer(scope, tcpPort, webSocketPort)
                reliableClient(scope, tcpPort, webSocketPort)
                server.close()
            }
            assertEquals(listOf("Hello over Tcp", "Hello over WebSocket", "true"), output)
            assertEquals(66048, reliableConfig.reliable.maxMessageSize)
        } finally {
            scope.cancel()
        }
    }

    /** The proxy of the guide, with a device on this machine; the name in its list is never looked up here. */
    @Test
    fun theProxyExampleWorks() = runBlocking(Dispatchers.IO) {
        val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        try {
            withTimeout(30.seconds) {
                val port = freePort()
                val gatewayPort = ServerSocket(0).use { it.localPort }
                val device = CoapServer(KtorUdpTransport.bind("127.0.0.1", port), scope) {
                    resource("temperature") { get { CoapResponse.content("21.5") } }
                }
                val gateway = gateway(scope, gatewayPort, "coap://127.0.0.1:$port")
                assertEquals("21.5", readThroughGateway(scope, gatewayPort, "coap://127.0.0.1:$port"))

                val client = CoapClient(listOf(KtorWebSocketConnector()), scope)
                assertEquals("up", client.get("coap+ws://127.0.0.1:$gatewayPort/status").payloadAsText())
                client.close()
                gateway.close()
                device.close()
            }
        } finally {
            scope.cancel()
        }
    }

    /** What is written to one of two radios is news for the other, which knows it by [name]. */
    private class TestRadio(private val name: String) : Radio {
        private val news = Channel<Radio.News>(Channel.UNLIMITED)
        lateinit var other: TestRadio
        var largest = 0

        override suspend fun news(): Radio.News = news.receive()

        override suspend fun write(device: String, packet: ByteArray) {
            check(device == other.name && packet.size <= packetSize(device)) { "$device, ${packet.size} bytes" }
            largest = maxOf(largest, packet.size)
            other.news.send(Radio.News(name, packet))
        }

        override fun packetSize(device: String): Int = 90

        fun lose(device: String) {
            news.trySend(Radio.News(device, packet = null))
        }

        override fun stop() {
            news.close()
        }
    }

    @Test
    fun aRadioWorks() = runBlocking {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            withTimeout(30.seconds) {
                val port = freePort()
                val atHub = TestRadio("hub")
                val atLamp = TestRadio("lamp-7").also { it.other = atHub }
                atHub.other = atLamp
                val hub = hub(scope, port, atHub)
                val isWorking = CompletableDeferred<Unit>()
                hub.add(
                    object : CoapResource("never") {
                        override suspend fun handleGet(context: RequestContext): CoapResponse {
                            isWorking.complete(Unit)
                            awaitCancellation()
                        }
                    },
                )
                val lamp = radioClient(scope, atLamp)
                assertEquals("12:00", lamp.get("coap://hub/time").payloadAsText())
                val client = CoapClient(KtorUdpTransport.bind(), scope)
                assertEquals("12:00", client.get("coap://127.0.0.1:$port/time").payloadAsText())
                client.close()

                val waiting = async { runCatching { lamp.get("coap://hub/never") } }
                isWorking.await()
                atLamp.lose("hub")
                val failure = waiting.await().exceptionOrNull() as CoapException
                assertEquals(Reason.SESSION_ENDED, failure.reason)
                assertEquals("12:00", lamp.get("coap://hub/time").payloadAsText())
                assertTrue(atLamp.largest <= 90)
                lamp.close()
                hub.close()
            }
        } finally {
            scope.cancel()
        }
    }

    /** A file goes down and another up, in pieces, and both arrive whole. */
    @Test
    fun theLargeFilesWork() = runBlocking {
        val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        val folder = Files.createTempDirectory("kcoap-guide")
        try {
            withTimeout(30.seconds) {
                val image = Random(1).nextBytes(100_000)
                val log = Random(2).nextBytes(60_000)
                val file = Files.write(folder.resolve("image"), image)
                val port = freePort()
                FileChannel.open(file).use { channel ->
                    val server = CoapServer(KtorUdpTransport.bind("127.0.0.1", port), scope) {
                        maintenance(fileBody(channel), byteArrayOf(7), folder)
                    }
                    val client = CoapClient(KtorUdpTransport.bind("127.0.0.1"), scope)
                    val target = ByteArrayOutputStream()
                    maintain(client, "coap://127.0.0.1:$port", log.asBodySource(), target)
                    assertContentEquals(image, target.toByteArray())
                    assertContentEquals(log, Files.readAllBytes(folder.resolve("latest.log")))
                    assertEquals(2, folder.listDirectoryEntries().size, "no part of an upload is left")
                    client.close()
                    server.close()
                }
            }
        } finally {
            scope.cancel()
            folder.toFile().deleteRecursively()
        }
    }

    /**
     * The Q-Block example over real UDP: the probe finds support, the body goes down and up in Non-confirmable
     * bursts (after the server checked the client's address with Echo, the default policy), and the defaults
     * are what the guide says: Q-Block off on both sides.
     */
    @Test
    fun theQBlockExampleWorks() = runBlocking(Dispatchers.IO) {
        val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        try {
            withTimeout(30.seconds) {
                val port = freePort()
                val server = qBlockServer(scope, port)
                qBlockClient(scope, port)
                val state = server.qBlock.state()
                assertTrue(state.servedBodies >= 1, "the GET went down in Q-Block2: $state")
                assertTrue(state.completedBodies >= 1, "the PUT went up in Q-Block1: $state")
                val check = CoapClient(KtorUdpTransport.bind("127.0.0.1"), scope)
                val stored = check.get("coap://127.0.0.1:$port/upload").payload
                assertEquals((0 until 20_000).map { (it % 251).toByte() }, stored.toList(), "the upload arrived whole")
                check.close()
                server.close()
            }
            assertEquals(listOf("20000 bytes down and up"), output)
            assertEquals(QBlockMode.OFF, QBlockClientConfig().mode, "the client's Q-Block is off by default")
            assertEquals(false, QBlockServerConfig().isEnabled, "the server's Q-Block is off by default")
            assertEquals(false, QBlockClientConfig().withMessageSecurity)
            assertEquals(false, QBlockServerConfig().withMessageSecurity)
            assertEquals(false, QBlockClientConfig().onReliableTransports)
            assertEquals(true, QBlockServerConfig().onReliableTransports)
            assertEquals(AmplificationPolicy.Q_BLOCK_BURSTS, CoapServerConfig().amplification)
            assertEquals(10, TransmissionParameters().maxPayloads)
            assertEquals(1.hours, QBlockClientConfig().capabilityLifetime)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun thePeerAndConfigurationExamplesWork() = runBlocking(Dispatchers.IO) {
        val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        try {
            val port = freePort()
            val (client, server) = peer(scope, port)
            val traced = CoapClient(KtorUdpTransport.bind("127.0.0.1"), scope, endpointConfig = config)
            assertEquals("ok", traced.get("coap://127.0.0.1:$port/status").payloadAsText())
            assertEquals("ok", client.get("coap://127.0.0.1:$port/status").payloadAsText())
            assertEquals(2, output.count { it.startsWith("->") || it.startsWith("<-") })
            traced.close()
            server.close()
            client.endpoint.close()
        } finally {
            scope.cancel()
        }
    }
}
