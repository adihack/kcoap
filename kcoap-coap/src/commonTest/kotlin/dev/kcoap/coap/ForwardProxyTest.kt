package dev.kcoap.coap

import dev.kcoap.coap.ProxyFixture.Companion.LONG
import dev.kcoap.coap.ProxyFixture.Companion.ORIGIN
import dev.kcoap.coap.ProxyFixture.Companion.PROXY_URI
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ForwardProxy
import dev.kcoap.coap.server.ForwardProxyConfig
import dev.kcoap.coap.server.ProxyPolicy
import dev.kcoap.coap.server.ProxyRequest
import dev.kcoap.coap.server.ProxyTargets
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.ResponseMode
import dev.kcoap.coap.stack.TokenGenerator
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogRecord
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.CoapScheme.COAPS_TCP
import dev.kcoap.transport.CoapScheme.COAPS_WS
import dev.kcoap.transport.CoapScheme.COAP_TCP
import dev.kcoap.transport.CoapScheme.COAP_WS
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout

/** A server that forwards requests to other servers (RFC 7252 §5.7.2, `CoapServerConfig.proxy`, ADR 0026). */
class ForwardProxyTest {
    /**
     * RFC 8323 Figure 18: a client reaches a `coap` server through a proxy with a WebSocket endpoint, each side with
     * a token of its own. The proxy adds a Hop-Limit, which the figure is older than (RFC 8768 §3).
     */
    @Test
    fun rfc8323Figure18() = runTest {
        val udp = StackFixture(this)
        val server = Endpoint.Udp("2001:db8::1", 5683)
        val origin = udp.network.attach(server)
        udp.scripted(origin) { CoapMessage.response(it, CoapCode.CONTENT) { payload = "ready".encodeToByteArray() } }
        val tokens = TokenGenerator { byteArrayOf(0x0a, 0x15) }
        val upstream = CoapEndpoint(udp.transport(), backgroundScope, udp.endpointConfig(tokenGenerator = tokens))
        val own = "coap+ws://127.0.0.1:80"
        val targets = ProxyTargets { server("coap://[2001:db8::1]") }
        val web = ReliableFixture(this)
        val proxy = ForwardProxy(listOf(CoapUri.parse(own)), targets, upstream)
        web.server(80, CoapScheme.COAP_WS, CoapServerConfig(proxy = proxy)) {}

        val browser = web.endpoint()
        val request = CoapMessage.request(CoapCode.GET) { options { proxyUri("coap://[2001:db8::1]/") } }
        val at = Endpoint.WebSocket.of("127.0.0.1", 80)
        val token = byteArrayOf(0x7d)
        val exchange = browser.openExchange(at, request, confirmable = true, security = null, token = token)
        val response = browser.awaitResponse(exchange, LONG)

        assertEquals("ready", response.payloadAsText())
        assertContentEquals(byteArrayOf(0x7d), response.token)
        val sent = udp.sentBy(upstream).single()
        assertEquals(CoapMessageType.CON, sent.type)
        assertEquals(CoapCode.GET, sent.code)
        assertContentEquals(byteArrayOf(0x0a, 0x15), sent.token)
        assertEquals(listOf(CoapOptions.HOP_LIMIT.number), sent.options.map { it.number })
    }

    @Test
    fun aRequestOfTheClientsProxySettingArrivesAsItWasMeant() = runTest {
        val setup = proxied()
        setup.origin {
            resource("a") {
                resource("b") {
                    post {
                        CoapResponse.content("${options.uriHost} $path?${query.joinToString("&")} ${payloadAsText()}")
                    }
                }
            }
        }
        val response = setup.client().post("coap://10.20.0.7/a/b?c=d&e=f", "body".encodeToByteArray())

        assertEquals("null /a/b?c=d&e=f body", response.payloadAsText())
        val sent = setup.forwarded.single().options
        assertNull(sent.proxyScheme)
        assertNull(sent.proxyUri)
        assertNull(sent.uriPort)
        setup.assertIdle()
    }

    /** A name goes on, so that a server with several of them knows which one was meant (RFC 7252 §5.10.1). */
    @Test
    fun aServerIsToldTheNameItWasAskedBy() = runTest {
        val resolved = mutableListOf<String>()
        val setup = proxied(ProxyTargets { server("coap://boiler.example.org") }) {
            verifiesClientAddresses = false
            resolver = { uri ->
                resolved += uri.host
                Endpoint.Udp("10.20.0.7", uri.port)
            }
        }
        setup.origin { resource("name") { get { CoapResponse.content(options.uriHost.orEmpty()) } } }

        assertEquals("boiler.example.org", setup.client().get("coap://Boiler.example.org/name").payloadAsText())
        assertEquals(listOf("boiler.example.org"), resolved)
    }

    /**
     * RFC 7252 §5.10.2: Proxy-Uri "MUST take precedence over any of the Uri-Host, Uri-Port, Uri-Path, or Uri-Query
     * options".
     */
    @Test
    fun rfc7252Section5_10_2ProxyUriWinsOverUriOptions() = runTest {
        val setup = proxied()
        setup.origin { resource("right") { get { CoapResponse.content(query.toString()) } } }

        val response = setup.raw().ask {
            options {
                proxyUri("coap://10.20.0.7/right?q=1")
                uriHost("10.20.0.99")
                uriPort(99)
                uriPath("wrong")
                uriQuery("q=2")
            }
        }
        assertEquals("[q=1]", response.payloadAsText())
        assertEquals(setOf<Endpoint>(ORIGIN), setup.reached)
    }

    /** RFC 7252 §6.5: what is missing is the destination of the request, which here is the proxy. */
    @Test
    fun rfc7252Section6_5AMissingUriPortIsTheOneOfTheProxy() = runTest {
        val setup = proxied(
            ProxyTargets { network("10.20.0.0/16", ports = 5000..7000) },
            listOf("coap://192.0.2.1:6000", "coap+tcp://192.0.2.1:7000"),
        )
        setup.origin(Endpoint.Udp("10.20.0.7", 6000)) { resource("r") { get { CoapResponse.content("6000") } } }

        val response = setup.raw().ask {
            options {
                proxyScheme("coap")
                uriHost("10.20.0.7")
                uriPath("r")
            }
        }
        assertEquals("6000", response.payloadAsText())
    }

    @Test
    fun aMissingUriPortThatMayBeOneOfTwoIsNotGuessed() = runTest {
        val setup = proxied(addresses = listOf("coap://192.0.2.1", "coap://192.0.2.1:6000"))
        val response = setup.raw().ask {
            options {
                proxyScheme("coap")
                uriHost("10.20.0.7")
            }
        }
        assertEquals(CoapCode.BAD_REQUEST, response.code)
        assertTrue(setup.reached.isEmpty())
    }

    /** A proxy with and without TLS has an address for each, and a client came over one of the two. */
    @Test
    fun theSchemeOfTheConnectionTellsTheAddressesApart() = runTest {
        val setup = proxied(addresses = listOf("coaps://192.0.2.1", PROXY_URI))
        setup.origin { resource("r") { get { CoapResponse.content("ok") } } }
        assertEquals("ok", setup.client().get("coap://10.20.0.7/r").payloadAsText())

        for ((plain, tls) in listOf(COAP_TCP to COAPS_TCP, COAP_WS to COAPS_WS)) {
            for (isTlsEndedInFront in listOf(false, true)) {
                val web = ReliableFixture(this)
                val addresses = if (isTlsEndedInFront) listOf(tls) else listOf(plain, tls)
                val proxy = ForwardProxy(
                    addresses.map { CoapUri.parse("${it.scheme}://127.0.0.1:${it.defaultPort}") },
                    ProxyTargets { network("10.20.0.0/16", ports = 1..9000) }, setup.upstream,
                )
                val listeners = listOf(plain, tls).map { web.connections.listen(it.defaultPort, it) }
                CoapServer(listeners, backgroundScope, CoapServerConfig(proxy = proxy), web.endpointConfig()) {}
                for (scheme in listOf(plain, tls)) {
                    val expected = if (isTlsEndedInFront) tls else scheme
                    val port = expected.defaultPort
                    val origin = Endpoint.Udp("10.20.7.${port % 256}", port)
                    if (setup.stack.traffic.none { it.to == origin }) {
                        setup.origin(origin) { resource("r") { get { CoapResponse.content("$port") } } }
                    }
                    val raw = web.endpoint().apply { attach() }
                    val at = when (scheme) {
                        COAP_TCP, COAPS_TCP -> Endpoint.Tcp("127.0.0.1", scheme.defaultPort, scheme == COAPS_TCP)
                        else -> Endpoint.WebSocket.of("127.0.0.1", scheme.defaultPort, scheme == COAPS_WS)
                    }
                    val request = CoapMessage.request(CoapCode.GET) {
                        options { proxyScheme("coap").uriHost(origin.host).uriPath("r") }
                    }
                    val exchange = raw.openExchange(at, request, true, null, ResponseMode.Single)
                    assertEquals("$port", raw.awaitResponse(exchange, 1.minutes).payload.decodeToString(), "$scheme")
                }
            }
        }
    }

    /**
     * RFC 7252 §6.5: without Uri-Host a request is for the address it was sent to. Of several the proxy does not know
     * which that was, and does not guess, unless only one of them has the client's address family.
     */
    @Test
    fun aMissingUriHostThatMayBeOneOfTwoIsNotGuessed() = runTest {
        val targets = ProxyTargets { network("192.0.2.0/24", ports = 5700..5700) }
        suspend fun ask(vararg addresses: String): CoapMessage {
            val setup = proxied(targets, addresses.toList())
            setup.origin(Endpoint.Udp("192.0.2.1", 5700)) { resource("r") { get { CoapResponse.content("right") } } }
            val answer = setup.raw().ask { options { proxyScheme("coap").uriPort(5700).uriPath("r") } }
            assertEquals(answer.code == CoapCode.CONTENT, setup.reached.isNotEmpty())
            return answer
        }
        assertEquals("right", ask(PROXY_URI).payloadAsText())
        assertEquals("right", ask("coap://gateway.example.org", PROXY_URI).payloadAsText())
        assertEquals("right", ask("coap://[2001:db8::1]", PROXY_URI, "coap+tcp://198.51.100.1").payloadAsText())
        assertEquals("right", ask(PROXY_URI, "$PROXY_URI:5684").payloadAsText())
        for (others in listOf(listOf("coap://198.51.100.1", PROXY_URI), listOf(PROXY_URI, "coap://198.51.100.1"))) {
            assertEquals(CoapCode.BAD_REQUEST, ask(*others.toTypedArray()).code)
        }
    }

    /** At whichever of its addresses a request arrived, one for no other server is for this one (§5.7.2). */
    @Test
    fun aRequestWithoutAHostForTheProxyItselfIsLocalAtEveryAddress() = runTest {
        val setup = proxied(
            addresses = listOf(PROXY_URI, "coap://198.51.100.1", "coap://gateway.example.org"),
            routes = { resource("own") { get { CoapResponse.content("own") } } },
        )
        assertEquals("own", setup.raw().ask { options { proxyScheme("coap").uriPath("own") } }.payloadAsText())
    }

    /**
     * RFC 7252 §5.7.2: a request for the proxy itself "MUST" be "a local (non-proxied) request", in each way a client
     * can write it, and whatever the policy says.
     */
    @Test
    fun rfc7252Section5_7_2ARequestForTheProxyItselfIsLocal() = runTest {
        val setup = proxied(
            addresses = listOf(PROXY_URI, "coap://Gateway.example.org"),
            routes = {
                resource("own") { get { CoapResponse.content("the proxy's $query ${options.map { it.number }}") } }
            },
        )
        val raw = setup.raw()
        val ways = listOf<OptionSet.Builder.() -> Unit>(
            { proxyUri("coap://192.0.2.1/own?x") },
            { proxyUri("coap://GATEWAY.example.org:5683/own?x") },
            { proxyUri("coap://gateway.example.org/own?x").uriHost("elsewhere").uriPath("wrong") },
            { proxyScheme("coap").uriHost("gateway.example.org").uriPath("own").uriQuery("x") },
            { proxyScheme("COAP").uriPath("own").uriQuery("x") },
        )
        for (way in ways) {
            val response = raw.ask { options(way) }
            assertEquals(CoapCode.CONTENT, response.code)
            assertTrue(response.payloadAsText().startsWith("the proxy's [x]"), response.payloadAsText())
            assertTrue("35" !in response.payloadAsText() && "39" !in response.payloadAsText(), response.payloadAsText())
        }
        assertTrue(setup.reached.isEmpty())
    }

    /**
     * What `ForwardProxy.addresses` warns of: to a policy that permits it, an address of the proxy that is not listed is
     * one like any other. So the proxy asks itself, and its own resources see it in place of the client.
     */
    @Test
    fun anAddressOfTheProxyThatIsNotListedIsAskedAsAnyOther() = runTest {
        val setup = proxied(
            ProxyTargets { server(PROXY_URI) },
            listOf("coap://gateway.example.org"),
            routes = { resource("who") { get { CoapResponse.content("$peer") } } },
        )
        val asked = setup.raw().ask { options { proxyUri("$PROXY_URI/who") } }
        assertEquals("${ProxyFixture.INSIDE}", asked.payloadAsText())
        val listed = setup.client(Endpoint.Udp("198.51.100.4", 4000)).get("coap://gateway.example.org/who")
        assertEquals("${Endpoint.Udp("198.51.100.4", 4000)}", listed.payloadAsText())
    }

    /**
     * RFC 8613 §10: what is protected for another server is not opened here, although this server has a context for the
     * same client; and what guards the server's own resources does not guard the others'.
     */
    @Test
    fun aServerWithMessageSecurityOpensOnlyWhatIsForItself() = runTest {
        val own = ServerSide()
        val setup = proxied(
            serverConfig = { CoapServerConfig(security = own, proxy = it) },
            routes = { resource("r") { get { CoapResponse.content("the proxy's") } } },
        )
        val behind = ServerSide()
        setup.origin(config = CoapServerConfig(security = behind)) {
            resource("r") { get { CoapResponse.content("the server's") } }
        }
        setup.origin(Endpoint.Udp("10.20.0.8", 5683)) { resource("r") { get { CoapResponse.content("open") } } }

        val protected = setup.client { security = ClientSide() }
        assertEquals("the server's", protected.get("coap://10.20.0.7/r").payloadAsText())
        assertEquals(0 to 1, own.protects to behind.protects)
        assertEquals("the proxy's", protected.get("$PROXY_URI/r").payloadAsText())
        assertEquals(1 to 1, own.protects to behind.protects)

        val plain = setup.client()
        assertEquals("open", plain.get("coap://10.20.0.8/r").payloadAsText())
        assertEquals(CoapCode.UNAUTHORIZED, plain.get("$PROXY_URI/r").code)
        setup.assertIdle()
    }

    /** RFC 7252 §5.10.4: 4.06 is the server's to say. The proxy passes on whatever that answered instead. */
    @Test
    fun theFormatOfAnAnswerIsBetweenTheClientAndTheServer() = runTest {
        val setup = proxied()
        setup.scriptedOrigin {
            CoapMessage.response(it, CoapCode.CONTENT) {
                options { contentFormat(ContentFormat.TEXT_PLAIN) }
                payload = "21.5".encodeToByteArray()
            }
        }
        val request = CoapRequest.Builder(CoapCode.GET, CoapUri.parse("coap://10.20.0.7/r")).accept(ContentFormat.CBOR)
        assertEquals("21.5", setup.client().request(request.build()).payloadAsText())
    }

    /** The reason that a client is not told is in the log, with the server and not with what was asked of it. */
    @Test
    fun theLogSaysWhyWithoutThePath() = runTest {
        val records = mutableListOf<LogRecord>()
        val stack = StackFixture(this)
        val logged = stack.endpointConfig().toBuilder().apply {
            loggerFactory = LoggerFactory(
                LogConfig.build {
                    level = LogLevel.DEBUG
                    sink = LogSink { records += it }
                },
            )
        }.build()
        val setup = proxied(stack = stack, endpointConfig = logged)
        val client = setup.client { requestTimeout = LONG }
        for (host in listOf("10.20.0.9", "192.0.2.77")) client.get("coap://$host/private?secret=1")

        val reasons = records.map { it.message }.filter { "Not forwarded" in it || "coap://10.20.0.9:5683:" in it }
        assertEquals(2, reasons.size, "$records")
        assertTrue("5.04" in reasons[0] && "192.0.2.77:5683" in reasons[1], "$reasons")
        assertTrue(reasons.none { "private" in it || "secret" in it }, "$reasons")
        assertTrue(records.none { it.level >= LogLevel.WARN }, "a client chooses what is refused: $records")

        // Nor does a client write lines of its own.
        records.clear()
        val raw = setup.raw()
        for (scheme in listOf("coap", "coaps")) {
            raw.ask { options { proxyScheme(scheme).uriHost("x\n2026 ERROR kcoap: \u001b[2J").uriPort(5683) } }
        }
        val log = records.joinToString("") { it.message }
        assertTrue("x%0A2026%20error" in log, log)
        assertTrue(log.none { it.isISOControl() }, log)
    }

    @Test
    fun requestsWithoutProxyOptionsAreTheServersOwn() = runTest {
        val setup = proxied(routes = { resource("own") { get { CoapResponse.content("mine") } } })
        val direct = setup.stack.client()
        assertEquals("mine", direct.get("coap://192.0.2.1/own").payloadAsText())
        assertEquals(CoapCode.NOT_FOUND, direct.get("coap://192.0.2.1/other").code)
    }

    @Test
    fun aServerWithoutAProxyStillRefuses() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server { }
        val client = fixture.client(CoapClientConfig { proxy = CoapUri.parse(fixture.uri(server)) })
        assertEquals(CoapCode.PROXYING_NOT_SUPPORTED, client.get("coap://10.20.0.7/r").code)
    }

    /** RFC 7252 §5.7.2 MUST: 5.05 from a proxy that will not. Each reason gives the same bytes, so none tells more. */
    @Test
    fun whatIsNotForwardedLooksTheSameWhateverTheReason() = runTest {
        val setup = proxied(
            ProxyTargets {
                network("10.20.0.0/16").except("10.20.0.99")
                server("coap://unknown.example.org")
                server("coap://moved.example.org")
                server("coap://home.example.org")
            },
        ) {
            verifiesClientAddresses = false
            resolver = { uri ->
                when (uri.host) {
                    "unknown.example.org" -> throw CoapException("No such host", CoapException.Reason.UNRESOLVED_HOST)
                    "moved.example.org" -> Endpoint.Udp("169.254.169.254", uri.port)
                    "home.example.org" -> Endpoint.Udp("192.0.2.1", uri.port)
                    else -> Endpoint.Udp(uri.host, uri.port)
                }
            }
        }
        val raw = setup.raw()
        val targets = listOf(
            "coap://192.0.2.77/", "coap://10.20.0.99/", "coap://10.20.0.7:5684/", "coap://nobody.example.org/",
            "coap://unknown.example.org/", "coap://moved.example.org/", "coap://home.example.org/", "coap://127.0.0.1/",
            "coap://[::1]/", "coap://0.0.0.0/", "coap://224.0.1.187/", "coap://255.255.255.255/",
            "coap://[fe80::1%25eth0]/", "coaps://10.20.0.7/", "coap+tcp://10.20.0.7/", "coap+ws://10.20.0.7/",
            "http://10.20.0.7/", "coap://10.20.0.7:0/", "coap://", "nonsense",
        )
        val answers = targets.map { target -> target to raw.ask { options { proxyUri(target) } } }
        val scheme = raw.ask { options { proxyScheme("http").uriHost("10.20.0.7").uriPort(5683) } }
        for ((target, answer) in answers + ("http scheme" to scheme)) {
            assertEquals(CoapCode.PROXYING_NOT_SUPPORTED, answer.code, target)
            assertContentEquals(answers.first().second.payload, answer.payload, target)
            assertEquals(answers.first().second.options, answer.options, target)
        }
        assertTrue(setup.reached.isEmpty(), "${setup.reached}")
        setup.assertIdle()
    }

    /**
     * What [ProxyPolicy] promises "whatever it says": a policy that permits everything is not even asked about these
     * addresses, and a name that leads to one is not forwarded either.
     */
    @Test
    fun someAddressesNoPolicyOpens() = runTest {
        val asked = mutableListOf<String>()
        val everything = object : ProxyPolicy {
            override suspend fun permitsTarget(request: ProxyRequest): Boolean = asked.add(request.target.host)
            override suspend fun permitsAddress(request: ProxyRequest, address: Endpoint.Udp): Boolean = true
        }
        val never = listOf(
            "0.0.0.0", "0.1.2.3", "224.0.1.187", "240.0.0.1", "255.255.255.255", "::", "ff02::fd", "::7f00:1",
            "2002:7f00:1::1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "2001::80ff:fffe",
        )
        val setup = proxied(everything) {
            verifiesClientAddresses = false
            resolver = { uri -> Endpoint.Udp(never[uri.host.substringBefore('.').toInt()], uri.port) }
        }
        val raw = setup.raw()
        for (address in never + "fe80::1%25eth0") {
            val host = if (':' in address) "[$address]" else address
            val answer = raw.ask { options { proxyUri("coap://$host/") } }
            assertEquals(CoapCode.PROXYING_NOT_SUPPORTED, answer.code, address)
        }
        assertEquals(emptyList(), asked)
        for (index in never.indices) {
            val answer = raw.ask { options { proxyUri("coap://$index.example.org/") } }
            assertEquals(CoapCode.PROXYING_NOT_SUPPORTED, answer.code, never[index])
        }
        assertEquals(never.size, asked.size, "a name may lead anywhere, so the policy is asked")
        assertTrue(setup.reached.isEmpty(), "${setup.reached}")
        setup.assertIdle()
    }

    @Test
    fun errorsAreTranslatedAndSayNothing() = runTest {
        val setup = proxied()
        setup.scriptedOrigin(Endpoint.Udp("10.20.0.10", 5683)) { null }
        setup.scriptedOrigin(Endpoint.Udp("10.20.0.11", 5683)) {
            CoapMessage.response(it, CoapCode.CONTENT) { options { add(CoapOption(2051, byteArrayOf(1))) } }
        }
        setup.scriptedOrigin(Endpoint.Udp("10.20.0.12", 5683)) {
            CoapMessage.response(it, CoapCode.CONTENT) { options { add(CoapOption(2050, byteArrayOf(1))) } }
        }
        setup.scriptedOrigin(Endpoint.Udp("10.20.0.13", 5683)) { CoapMessage.response(it, CoapCode.CONTINUE) }
        setup.scriptedOrigin(Endpoint.Udp("10.20.0.14", 5683)) {
            CoapMessage.response(it, CoapCode.CONTENT) {
                options { block2(BlockOption(3, true, 2)) }
                payload = ByteArray(64)
            }
        }
        // An endpoint that nobody serves on rejects requests with a Reset.
        CoapEndpoint(
            setup.stack.network.attach(Endpoint.Udp("10.20.0.15", 5683)), backgroundScope, setup.stack.endpointConfig(),
        ).attach()
        val client = setup.client { requestTimeout = LONG }

        suspend fun code(host: Int) = client.get("coap://10.20.0.$host/").also {
            assertEquals(0, it.options.maxAge)
            assertTrue("10.20" !in it.payloadAsText())
        }.code
        assertEquals(CoapCode.GATEWAY_TIMEOUT, code(9), "nobody is there")
        assertEquals(CoapCode.GATEWAY_TIMEOUT, code(10), "no answer")
        assertEquals(CoapCode.BAD_GATEWAY, code(11), "a critical option that is unsafe to forward")
        assertEquals(CoapCode.BAD_GATEWAY, code(12), "an elective one")
        assertEquals(CoapCode.BAD_GATEWAY, code(13), "2.31 to a whole request")
        assertEquals(CoapCode.BAD_GATEWAY, code(14), "a body that starts in the middle")
        assertEquals(CoapCode.BAD_GATEWAY, code(15), "a Reset")
        setup.assertIdle()
    }

    /** Blocks cut a body, not options, so a request may fit the client's side of the proxy and not the other. */
    @Test
    fun optionsThatDoNotFitTheInnerSideAreTooLarge() = runTest {
        val setup = proxied(upstreamDatagramSize = 300)
        setup.origin { resource("r") { get { CoapResponse.content("${query.size}") } } }
        val client = setup.client()
        suspend fun code(parameters: Int) =
            client.get("coap://10.20.0.7/r?" + List(parameters) { "x".repeat(100) }.joinToString("&")).code
        assertEquals(CoapCode.CONTENT, code(1))
        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, code(4))
        assertEquals(1, setup.forwarded.size)
        setup.assertIdle()
    }

    @Test
    fun aClosedUpstreamEndpointIsAnOverload() = runTest {
        val setup = proxied()
        setup.upstream.close()
        val response = setup.client().get("coap://10.20.0.7/")
        assertEquals(CoapCode.SERVICE_UNAVAILABLE, response.code)
        assertEquals(5, response.options.maxAge)
    }

    /** An error of the server is the server's answer, with its text. */
    @Test
    fun errorsOfTheServerGoThrough() = runTest {
        val setup = proxied()
        setup.origin {
            resource("busy") {
                get { CoapResponse.error(CoapCode.SERVICE_UNAVAILABLE, "later").withOptions { maxAge(30) } }
            }
        }
        val response = setup.client().get("coap://10.20.0.7/busy")
        assertEquals("later", response.payloadAsText())
        assertEquals(30, response.options.maxAge)
        assertEquals(CoapCode.NOT_FOUND, setup.client().get("coap://10.20.0.7/nothing").code)
    }

    /**
     * RFC 7252 §5.7.1: "Unsafe options in a response that are not recognized by the CoAP-to-CoAP proxy server MUST lead
     * to a 5.02", also where the client wants no response and gets this one all the same, for its Echo option.
     */
    @Test
    fun rfc7252Section5_7_1UnsafeOptionsStayHereWithNoResponseToo() = runTest {
        val setup = proxied()
        setup.scriptedOrigin {
            CoapMessage.response(it, CoapCode.UNAUTHORIZED) {
                options { echo(byteArrayOf(1)).add(65002, ByteArray(1)) }
            }
        }
        setup.raw().send(CoapCode.PUT) { options { proxyUri("coap://10.20.0.7/r").noResponse(26) } }
        delay(1.minutes)
        assertEquals(1, setup.forwarded.size)
        val sent = setup.stack.traffic.filter { it.from == ProxyFixture.PROXY }.mapNotNull { it.message }
        assertTrue(sent.none { 65002 in it.options || it.options.echo != null }, "$sent")
    }

    /** RFC 7967 §2: No-Response is unsafe to forward, so the proxy acts on it. */
    @Test
    fun rfc7967Section2NoResponseIsHeededOnBothSides() = runTest {
        val setup = proxied()
        var runs = 0
        setup.origin {
            resource("r") {
                put {
                    runs++
                    CoapResponse.changed()
                }
            }
        }
        val client = setup.client()
        val uri = CoapUri.parse("coap://10.20.0.7/r")
        assertNull(client.send(CoapRequest.Builder(CoapCode.PUT, uri).build()))
        runCurrent()
        assertEquals(1, runs)
        assertEquals(26, setup.forwarded.single().options.noResponse)
        setup.assertIdle()

        // The proxy leaves out what the client does not want, and has to know the answer for that.
        val answer = setup.raw().run {
            send(CoapCode.PUT) { options { proxyUri("coap://10.20.0.7/r").noResponse(2) } }
            receive()
        }
        assertEquals(CoapCode.EMPTY, answer.code)
        assertEquals(CoapMessageType.ACK, answer.type)
        assertNull(setup.forwarded.last().options.noResponse)
        assertEquals(2, runs)
        val wanted = setup.raw().ask(CoapCode.PUT) { options { proxyUri("coap://10.20.0.7/x").noResponse(2) } }
        assertEquals(CoapCode.NOT_FOUND, wanted.code)
    }

    /** The server's token and Message ID are the proxy's, and a request that the client repeats is forwarded once. */
    @Test
    fun aDuplicateIsForwardedOnce() = runTest {
        val setup = proxied()
        setup.origin { resource("r") { post { CoapResponse.changed() } } }
        val raw = setup.raw()
        repeat(3) {
            raw.send(CoapCode.POST) {
                messageId = 77
                token = byteArrayOf(9)
                options { proxyUri("coap://10.20.0.7/r") }
            }
            val response = raw.receive()
            assertEquals(CoapCode.CHANGED, response.code)
            assertContentEquals(byteArrayOf(9), response.token)
        }
        assertEquals(1, setup.forwarded.size)
    }

    @Test
    fun survivesLossOnBothSides() = runTest {
        val setup = proxied()
        var runs = 0
        setup.origin {
            resource("count") {
                post {
                    runs++
                    CoapResponse.content(payload)
                }
            }
        }
        setup.stack.network.conditions =
            LinkConditions(lossRate = 0.2, duplicationRate = 0.2, latency = 20.milliseconds, jitter = 50.milliseconds)
        val clients = List(4) { setup.client { requestTimeout = LONG } }
        clients.mapIndexed { index, client ->
            async {
                List(5) { client.post("coap://10.20.0.7/count", "$index/$it".encodeToByteArray()).payloadAsText() }
            }
        }.awaitAll().forEachIndexed { index, answers -> assertEquals(List(5) { "$index/$it" }, answers) }
        assertEquals(20, runs)
        setup.assertIdle()
    }

    /** RFC 8323 §7.4 for requests: nobody waits for what a closed connection asked. */
    @Test
    fun aClosedConnectionCancelsWhatIsForwardedForIt() = runTest {
        val udp = StackFixture(this)
        val asked = CompletableDeferred<Unit>()
        CoapEndpoint(udp.network.attach(ORIGIN), backgroundScope, udp.endpointConfig()).let { endpoint ->
            dev.kcoap.coap.server.CoapServer(endpoint) {
                resource("slow") {
                    get {
                        asked.complete(Unit)
                        awaitCancellation()
                    }
                }
            }
        }
        val upstream = CoapEndpoint(udp.network.attach(ProxyFixture.INSIDE), backgroundScope, udp.endpointConfig())
        val web = ReliableFixture(this)
        val proxy = ForwardProxy(
            listOf(CoapUri.parse("coap+tcp://127.0.0.1")), ProxyTargets { network("10.20.0.0/16") }, upstream,
        )
        val server = web.server(config = CoapServerConfig(proxy = proxy)) {}
        val client = web.client(CoapClientConfig { this.proxy = CoapUri.parse("coap+tcp://127.0.0.1") })

        val call = launch { runCatching { client.get("coap://10.20.0.7/slow") } }
        asked.await()
        assertEquals(1, server.stats().proxiedExchanges)
        client.endpoint.close()
        runCurrent()
        assertEquals(0, server.stats().proxiedExchanges)
        assertEquals(0, upstream.stats().exchanges)
        assertTrue(web.events.none { it is EndpointEvent.LimitReached }, "a client that leaves is at no limit")
        call.join()
    }

    @Test
    fun closingTheServerCancelsWhatIsForwardedAndLeavesTheUpstreamOpen() = runTest {
        val setup = proxied()
        setup.scriptedOrigin { null }
        val call = launch { runCatching { setup.client().get("coap://10.20.0.7/") } }
        delay(1.seconds)
        assertEquals(1, setup.proxy.stats().proxiedExchanges)
        setup.proxy.close()
        runCurrent()
        assertEquals(0, setup.proxy.stats().proxiedExchanges)
        assertEquals(0, setup.upstream.stats().exchanges)
        assertNull(setup.upstream.closeCause)
        call.cancel()
    }

    @Test
    fun aServerThatNeverAnswersEndsWithTheExchangeTimeout() = runTest {
        val setup = proxied {
            verifiesClientAddresses = false
            exchangeTimeout = 30.seconds
        }
        // It acknowledges, so nothing is sent again, and then says no more.
        setup.origin { resource("never") { get { awaitCancellation() } } }
        val started = testScheduler.currentTime
        val response = setup.client().get("coap://10.20.0.7/never")
        assertEquals(CoapCode.GATEWAY_TIMEOUT, response.code)
        assertTrue(testScheduler.currentTime - started in 30_000L..31_000L)
        setup.assertIdle()
    }

    /** The time for one message, which ends before the one for all of them does. */
    @Test
    fun aServerHasTheRequestTimeoutForEachMessage() = runTest {
        val setup = proxied {
            verifiesClientAddresses = false
            requestTimeout = 10.seconds
        }
        setup.origin { resource("never") { get { awaitCancellation() } } }
        val started = testScheduler.currentTime
        assertEquals(CoapCode.GATEWAY_TIMEOUT, setup.client().get("coap://10.20.0.7/never").code)
        assertTrue(testScheduler.currentTime - started in 10_000L..11_000L)
        setup.assertIdle()
    }

    /** A policy that fails permits nothing, and says so as a failing handler does. */
    @Test
    fun aFailingPolicyPermitsNothing() = runTest {
        for (failsForTarget in listOf(true, false)) {
            val setup = proxied(
                object : ProxyPolicy {
                    override suspend fun permitsTarget(request: ProxyRequest) =
                        if (failsForTarget) error("broken") else true

                    override suspend fun permitsAddress(
                        request: ProxyRequest, address: Endpoint.Udp,
                    ): Boolean =
                        error("broken")
                },
            )
            val response = setup.raw().ask { options { proxyUri("coap://10.20.0.7/") } }
            assertEquals(CoapCode.INTERNAL_SERVER_ERROR, response.code)
            assertTrue(setup.reached.isEmpty())
            setup.assertIdle()
        }
    }

    @Test
    fun aRequestIsReportedWithoutItsPath() = runTest {
        val setup = proxied()
        setup.origin { resource("secret") { get { CoapResponse.content("x") } } }
        setup.client().get("coap://10.20.0.7/secret")
        val completed = setup.stack.events.filterIsInstance<EndpointEvent.RequestCompleted>()
        assertEquals(setOf(null, "/secret"), completed.map { it.resourcePath }.toSet(), "the proxy's and the server's")
    }

    @Test
    fun aProxyIsCheckedWhenItIsBuilt() = runTest {
        val endpoint = StackFixture(this).endpoint()
        val names = ProxyTargets { server("coap://example.org") }
        val none = ProxyTargets { }
        val own = listOf(CoapUri.parse(PROXY_URI))
        assertFailsWith<IllegalArgumentException> { ForwardProxy(emptyList(), none, endpoint) }
        assertFailsWith<IllegalArgumentException> {
            ForwardProxy(listOf(CoapUri.parse("$PROXY_URI/path")), none, endpoint)
        }
        assertFailsWith<IllegalArgumentException>("the default resolver knows no names") {
            ForwardProxy(own, names, endpoint)
        }
        assertFailsWith<IllegalArgumentException>("the servers are asked over UDP") {
            ForwardProxy(own, none, ReliableFixture(this).endpoint())
        }
        ForwardProxy(own, names, endpoint, ForwardProxyConfig { resolver = { Endpoint.Udp("192.0.2.9", it.port) } })

        for (name in listOf("", "two words", "umlaut-ü", "x".repeat(41), "tab\t")) {
            assertFailsWith<IllegalArgumentException>(name) { ForwardProxyConfig { this.name = name } }
        }
        val wrong = listOf<ForwardProxyConfig.Builder.() -> Unit>(
            { initialHopLimit = 0 }, { initialHopLimit = 256 }, { maxExchanges = 0 }, { maxExchangesPerClient = 0 },
            { maxExchangesPerOrigin = 0 }, { maxUnverifiedExchanges = -1 }, { maxObservations = -1 },
            { maxObservationsPerOrigin = -1 }, { maxResponseBodySize = 0 }, { requestTimeout = 0.seconds },
            { exchangeTimeout = 0.seconds },
        )
        for (block in wrong) assertFailsWith<IllegalArgumentException> { ForwardProxyConfig(block) }
        val changed = ForwardProxyConfig { maxExchanges = 7 }.toBuilder().apply { initialHopLimit = 3 }.build()
        assertEquals(7 to 3, changed.maxExchanges to changed.initialHopLimit)
    }

    @Test
    fun aHangingResolverDoesNotHoldTheRequestForGood() = runTest {
        val setup = proxied(ProxyTargets { server("coap://slow.example.org") }) {
            verifiesClientAddresses = false
            resolver = { awaitCancellation() }
        }
        val response = withTimeout(LONG) { setup.client { requestTimeout = LONG }.get("coap://slow.example.org/") }
        assertEquals(CoapCode.PROXYING_NOT_SUPPORTED, response.code)
        setup.assertIdle()
    }
}
