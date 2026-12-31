package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.EndpointResolver
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import dev.kcoap.transport.SessionId
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest

/**
 * A client whose requests go to a proxy (RFC 7252 §5.7.2, `CoapClientConfig.proxy`): what they say on the wire. The proxy
 * here answers from a script; `ForwardProxyTest` has one that forwards.
 */
class ClientProxyTest {
    /** A client behind a proxy that answers with [answer]; [requests] are those the proxy got. */
    private class Setup(val fixture: StackFixture, val proxy: InMemoryTransport, val client: CoapClient) {
        val requests: List<CoapMessage> get() = fixture.sentBy(client.endpoint).filter { it.isRequest }
    }

    private suspend fun TestScope.setup(
        configure: CoapClientConfig.Builder.() -> Unit = {},
        answer: suspend (CoapMessage) -> CoapMessage? = { CoapMessage.response(it, CoapCode.CONTENT) },
    ): Setup {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        fixture.scripted(transport, answer)
        val config = CoapClientConfig {
            proxy = CoapUri.parse(transport.uri(""))
            configure()
        }
        return Setup(fixture, transport, fixture.client(config))
    }

    /** The Proxy-* and Uri-* options of this request. */
    private fun CoapMessage.target(): String = with(options) {
        val path = uriPath.takeIf { it.isNotEmpty() }
        val query = uriQuery.takeIf { it.isNotEmpty() }
        val proxied = listOf("uri" to proxyUri, "scheme" to proxyScheme)
        val named = proxied + listOf("host" to uriHost, "port" to uriPort, "path" to path, "query" to query)
        named.filter { it.second != null }.joinToString(" ") { (name, value) -> "$name=$value" }
    }

    /**
     * RFC 7252 §6.4 step 7: "If |port| does not equal the request's destination UDP port, include a Uri-Port Option".
     * The destination is the proxy, so the default port of `coap` has to be said when the proxy has another one.
     */
    @Test
    fun rfc7252Section6_4UriPortWheneverItDiffersFromTheProxys() = runTest {
        val setup = setup()
        val port = setup.proxy.localEndpoint.port

        setup.client.get("coap://device.example.org/a/b?c=d")
        setup.client.get("coap://device.example.org:$port/a")
        setup.client.get("coap://device.example.org:7000")

        assertEquals(
            listOf(
                "scheme=coap host=device.example.org port=5683 path=[a, b] query=[c=d]",
                "scheme=coap host=device.example.org path=[a]",
                "scheme=coap host=device.example.org port=7000",
            ),
            setup.requests.map { it.target() },
        )
    }

    /** Step 5: Uri-Host may be left out only for the literal address that the request goes to, which is the proxy's. */
    @Test
    fun rfc7252Section6_4UriHostForAnyAddressButTheProxys() = runTest {
        val setup = setup()

        setup.client.get("coap://198.51.100.9:7000/a")
        setup.client.get("coap://[2001:DB8::9]:7000/a")
        setup.client.get("coap://${setup.proxy.localEndpoint.host}:7000/a")

        assertEquals(
            listOf(
                "scheme=coap host=198.51.100.9 port=7000 path=[a]",
                "scheme=coap host=[2001:db8::9] port=7000 path=[a]",
                "scheme=coap port=7000 path=[a]",
            ),
            setup.requests.map { it.target() },
        )
    }

    /** The scheme of the proxy says how to reach it, and that of the request what the proxy is to do (RFC 7252 §5.10.2). */
    @Test
    fun aWebSocketToTheProxyAndACoapTarget() = runTest {
        val fixture = ReliableFixture(this)
        fixture.server(port = 443, scheme = CoapScheme.COAPS_WS) {}
        val client = fixture.client(CoapClientConfig { proxy = CoapUri.parse("coaps+ws://127.0.0.1") })

        val response = client.get("coap://10.20.0.7/lights")

        assertEquals(CoapCode.PROXYING_NOT_SUPPORTED, response.code)
        val request = fixture.sent(CoapCode.GET, byServer = false).single()
        assertEquals("scheme=coap host=10.20.0.7 port=5683 path=[lights]", request.target())
    }

    /** Only the proxy's name is looked up here; the proxy looks up the others. */
    @Test
    fun theProxyLooksTheServerUp() = runTest {
        val fixture = StackFixture(this)
        val transport = fixture.transport()
        fixture.scripted(transport) { CoapMessage.response(it, CoapCode.CONTENT) }
        val lookedUp = mutableListOf<String>()
        val client = fixture.client(
            CoapClientConfig {
                proxy = CoapUri.parse("coap://proxy.example.org")
                resolver = EndpointResolver { uri ->
                    lookedUp += uri.host
                    transport.localEndpoint
                }
            },
        )

        client.get("coap://device.example.org/a")

        assertEquals(listOf("proxy.example.org"), lookedUp)
        val request = fixture.sentBy(client.endpoint).first()
        assertEquals("scheme=coap host=device.example.org port=5683 path=[a]", request.target())
    }

    /** A session's address is no host, so nothing about the target can be left out as "the same as the proxy's". */
    @Test
    fun anEndpointWithoutAHostGetsTheWholeTarget() = runTest {
        val fixture = StackFixture(this)
        val session = Endpoint.Secure(SessionId(1), 0, Endpoint.Udp("192.0.2.1", 5684), PeerIdentity.None)
        val sent = mutableListOf<CoapMessage>()
        val security = object : SimpleClientSecurity {
            override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int): Nothing {
                sent += request
                error("seen")
            }
        }
        val client = fixture.client(
            CoapClientConfig {
                this.security = security
                proxy = CoapUri.parse("coap://proxy.example.org")
                resolver = EndpointResolver { session }
            },
        )

        assertFailsWith<CoapException> { client.get("coap://192.0.2.7/a") }

        assertEquals("scheme=coap host=192.0.2.7 port=5683 path=[a]", sent.single().target())
    }

    @Test
    fun observeBlockwiseAndDiscoveryGoThroughTheProxy() = runTest {
        val body = ByteArray(1500) { it.toByte() }
        val received = mutableListOf<Byte>()
        val setup = setup { request ->
            val block = request.options.block1
            when {
                request.options.observe == 0L ->
                    CoapMessage.response(request, CoapCode.CONTENT) { options { observe(7) } }
                request.options.uriPath.lastOrNull() == "core" -> CoapMessage.response(request, CoapCode.CONTENT) {
                    options { contentFormat(ContentFormat.LINK_FORMAT) }
                    payload = "</a>".encodeToByteArray()
                }
                block != null -> {
                    received += request.payload.toList()
                    val code = if (block.more) CoapCode.CONTINUE else CoapCode.CHANGED
                    CoapMessage.response(request, code) { options { block1(block) } }
                }
                else -> CoapMessage.response(request, CoapCode.CONTENT)
            }
        }
        val device = "coap://device.example.org"

        setup.client.observe("$device/state").first()
        runCurrent()
        assertEquals(CoapCode.CHANGED, setup.client.put("$device/upload", body).code)
        assertEquals(listOf("/a"), setup.client.discover(device).map { it.target })

        assertContentEquals(body, received.toByteArray())
        val targets = setup.requests.map { "${it.options.observe ?: ""} ${it.target()}".trim() }.distinct()
        assertEquals(
            listOf("0", "1").map { "$it scheme=coap host=device.example.org port=5683 path=[state]" } +
                "scheme=coap host=device.example.org port=5683 path=[upload]" +
                "scheme=coap host=device.example.org port=5683 path=[.well-known, core]",
            targets,
        )
    }

    /** RFC 7252 §5.4.2: Proxy-Scheme, Uri-Host and Uri-Port are part of the cache key, so two servers share nothing. */
    @Test
    fun theCacheKeepsTheServersApart() = runTest {
        val setup = setup({ responseCache = ResponseCacheConfig() }) { request ->
            CoapMessage.response(request, CoapCode.CONTENT) {
                payload = request.options.uriHost.orEmpty().encodeToByteArray()
            }
        }

        repeat(2) {
            assertEquals("one", setup.client.get("coap://one/a").payloadAsText())
            assertEquals("two", setup.client.get("coap://two/a").payloadAsText())
        }

        assertEquals(2, setup.requests.size, "the second time from the cache")
    }

    /** RFC 9175 §2.3: "A client MUST only send Echo option values to endpoints it received them from". */
    @Test
    fun theEchoOfOneServerNeverGoesToAnother() = runTest {
        val setup = setup { request ->
            CoapMessage.response(request, CoapCode.CONTENT) {
                if (request.options.uriHost == "one") options { echo(byteArrayOf(1, 1)) }
            }
        }

        listOf("one", "two", "one").forEach { setup.client.get("coap://$it/a") }

        val sent = setup.requests.map { it.options.uriHost to it.options.echo?.toList() }
        assertEquals(listOf("one" to null, "two" to null, "one" to listOf<Byte>(1, 1)), sent)
    }

    /** RFC 7252 §5.7: for a secure scheme "the request towards the proxy SHOULD be sent using DTLS", or its equivalent. */
    @Test
    fun aSecureTargetNeedsASecureWayToTheProxy() = runTest {
        val setup = setup()
        for (target in listOf("coaps://device/a", "coaps+tcp://device/a", "coaps+ws://device/a")) {
            val error = assertFailsWith<CoapException> { setup.client.get(target) }
            assertEquals(CoapException.Reason.TRANSPORT_UNAVAILABLE, error.reason)
        }
        assertTrue(setup.fixture.traffic.isEmpty(), "nothing was sent")

        val fixture = ReliableFixture(this)
        fixture.server(port = 443, scheme = CoapScheme.COAPS_WS) {}
        val client = fixture.client(CoapClientConfig { proxy = CoapUri.parse("coaps+ws://127.0.0.1") })
        assertEquals(CoapCode.PROXYING_NOT_SUPPORTED, client.get("coaps://device/a").code)
        val request = fixture.sent(CoapCode.GET, byServer = false).single()
        assertEquals("scheme=coaps host=device port=5684 path=[a]", request.target())
    }

    @Test
    fun proxyOptionsOfTheApplicationAreRefused() = runTest {
        val setup = setup()
        val request = CoapRequest.Builder(CoapCode.GET, CoapUri.parse("coap://device/a"))
        val withUri = request.build().toBuilder().options { proxyUri("coap://other/a") }.build()
        val withScheme = request.build().toBuilder().options { proxyScheme("coap") }.build()

        for (each in listOf(withUri, withScheme)) {
            assertFailsWith<IllegalArgumentException> { setup.client.request(each) }
            assertFailsWith<IllegalArgumentException> { setup.client.send(each) }
            assertFailsWith<IllegalArgumentException> { setup.client.observe(each).first() }
        }
        assertTrue(setup.fixture.traffic.isEmpty(), "nothing was sent")
    }

    /** RFC 9177 §4.1: Q-Block1 and Q-Block2 are unsafe to forward, so a proxy that does not know them refuses them. */
    @Test
    fun qBlockStaysOff() = runTest {
        val setup = setup({ qBlock = QBlockClientConfig(mode = QBlockMode.PROBE) })

        setup.client.put("coap://device/a", ByteArray(1500))

        val numbers = setup.requests.flatMap { request -> request.options.map { it.number } }.toSet()
        assertTrue(CoapOptions.BLOCK1.number in numbers)
        assertTrue(CoapOptions.Q_BLOCK1.number !in numbers && CoapOptions.Q_BLOCK2.number !in numbers)
    }

    @Test
    fun pingAsksTheProxy() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server {}
        val client = fixture.client(CoapClientConfig { proxy = CoapUri.parse(fixture.uri(server)) })

        assertTrue(client.ping("coap://unknown.example.org"))
    }

    @Test
    fun theProxyIsAnAuthorityOnly() {
        assertFailsWith<IllegalArgumentException> { CoapClientConfig { proxy = CoapUri.parse("coap://proxy/a") } }
        assertFailsWith<IllegalArgumentException> { CoapClientConfig { proxy = CoapUri.parse("coap://proxy?a") } }
        val config = CoapClientConfig { proxy = CoapUri.parse("coap://proxy/") }
        assertEquals("coap://proxy/", config.toBuilder().build().proxy.toString())
        assertTrue("proxy=coap://proxy" in config.toString(), config.toString())
        assertNull(CoapClientConfig.Default.proxy)
    }
}
