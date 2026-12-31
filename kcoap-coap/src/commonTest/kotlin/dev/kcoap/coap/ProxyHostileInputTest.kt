package dev.kcoap.coap

import dev.kcoap.coap.ProxyFixture.Companion.INSIDE
import dev.kcoap.coap.ProxyFixture.Companion.PROXY
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ProxyTargets
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runTest

/** What a client or a server may send to a proxy, neither of which it can trust. */
class ProxyHostileInputTest {
    /** RFC 7252 §5.7.1 and §5.10.2: what cannot be read is no reason to guess, and 4.02 for what is unsafe. */
    @Test
    fun malformedRequestsAreAnsweredAndNotForwarded() = runTest {
        val setup = proxied(serverConfig = { CoapServerConfig(maxRequestBodySize = 2000, proxy = it) })
        val raw = setup.raw()
        val target = "coap://10.20.0.7/r"
        val badOption = listOf<OptionSet.Builder.() -> Unit>(
            { proxyUri(target).proxyUri2(target) },
            { proxyScheme("coap").add(39, "coap".encodeToByteArray()).uriHost("10.20.0.7") },
            { add(35, byteArrayOf(-1, -2, -3)) },
            { add(35, ByteArray(0)) },
            { add(39, byteArrayOf(-1)) },
            { proxyScheme("coap").uriHost("10.20.0.7").add(7, ByteArray(3)) },
            { proxyScheme("coap").add(3, ByteArray(256) { 'a'.code.toByte() }) },
            { proxyUri(target).add(6, ByteArray(4)) },
            { proxyUri(target).add(27, ByteArray(4)) },
            { proxyUri(target).add(258, ByteArray(2)) },
            { proxyUri(target).add(2050, ByteArray(1)) },
            { proxyUri(target).add(2051, ByteArray(1)) },
        )
        for ((index, options) in badOption.withIndex()) {
            assertEquals(CoapCode.BAD_OPTION, raw.ask { options(options) }.code, "$index")
        }
        // An address or host that is none, whatever it looks like.
        val hosts = listOf(
            "..", "a..b", "10.20.0.7.", "0x0a.0x14.0.7", "169083911", "10.20.7", "::1", "[::1", "%", "a b", "ä", "",
        )
        for (host in hosts) {
            val response = raw.ask { options { proxyScheme("coap").uriHost(host).uriPort(5683) } }
            val isRefused = response.code.isClientError || response.code == CoapCode.PROXYING_NOT_SUPPORTED
            assertTrue(isRefused, "$host ${response.code}")
        }
        // In lower case it is longer than a host may be: 254 bytes become 381.
        val grows = raw.ask { options { proxyScheme("coap").uriHost("\u0130".repeat(127)).uriPort(5683) } }
        assertEquals(CoapCode.PROXYING_NOT_SUPPORTED, grows.code)
        assertTrue(setup.reached.isEmpty(), "${setup.reached}")
        setup.assertIdle()
        assertEquals(0, setup.proxy.stats().block1Transfers)
    }

    private fun OptionSet.Builder.proxyUri2(uri: String) = add(35, uri.encodeToByteArray())

    /** Every form of an address that is not to be reached, whether written, resolved, or hidden in another one. */
    @Test
    fun addressesThatLeadInsideAreRefusedHoweverWritten() = runTest {
        val hidden = listOf(
            "127.0.0.1", "0.0.0.0", "169.254.169.254", "224.0.0.1", "255.255.255.255", "::", "::1", "::ffff:127.0.0.1",
            "::ffff:169.254.169.254", "::ffff:0.0.0.0", "64:ff9b::7f00:1", "2002:7f00:1::", "::127.0.0.1", "fe80::1",
            "ff02::1", "64:ff9b:1::7f00:1", "64:ff9b:1::a14:7", "::ffff:0:127.0.0.1", "::ffff:0:a9fe:a9fe",
        )
        var next = ""
        val setup = proxied(
            ProxyTargets {
                server("coap://name.example.org")
                network("0.0.0.0/0")
                network("::/0")
            },
        ) {
            verifiesClientAddresses = false
            resolver = { uri -> Endpoint.Udp(if (uri.host == "name.example.org") next else uri.host, uri.port) }
        }
        val raw = setup.raw()
        val bodies = mutableListOf<ByteArray>()
        for (address in hidden) {
            val literal = if (':' in address) "[$address]" else address
            val written = raw.ask { options { proxyUri("coap://$literal/") } }
            next = address
            val resolved = raw.ask { options { proxyUri("coap://name.example.org/") } }
            for (response in listOf(written, resolved)) {
                assertEquals(CoapCode.PROXYING_NOT_SUPPORTED, response.code, address)
                bodies += UdpMessageCodec.encode(response.toBuilder().apply {
                    messageId = 0
                    token = ByteArray(0)
                }.build())
            }
        }
        for (body in bodies) assertContentEquals(bodies.first(), body)
        assertTrue(setup.reached.isEmpty(), "${setup.reached}")
    }

    /**
     * DNS rebinding: a name that leads to a permitted address when it is checked and to another one afterwards. The
     * proxy looks it up once for a request, and sends that to the address it checked.
     */
    @Test
    fun aNameIsLookedUpOnceForEachRequest() = runTest {
        val answers = ArrayDeque(listOf("10.20.0.7", "127.0.0.1", "10.20.0.7"))
        val setup = proxied(ProxyTargets { server("coap://name.example.org", within = "10.20.0.0/16") }) {
            verifiesClientAddresses = false
            resolver = { uri -> Endpoint.Udp(answers.removeFirst(), uri.port) }
        }
        setup.origin { resource("r") { get { CoapResponse.content(ByteArray(3000)) } } }
        val client = setup.client()
        val codes = List(3) { client.get("coap://name.example.org/r").code }
        assertEquals(listOf(CoapCode.CONTENT, CoapCode.PROXYING_NOT_SUPPORTED, CoapCode.CONTENT), codes)
        assertEquals(setOf<Endpoint>(ProxyFixture.ORIGIN), setup.reached)
    }

    /** What the servers send: unasked, malformed, and from others than those who were asked. */
    @Test
    fun aServersNonsenseDoesNotReachTheClient() = runTest {
        val setup = proxied()
        val random = Random(8)
        setup.scriptedOrigin { null }
        val raw = setup.raw()
        raw.send { options { proxyUri("coap://10.20.0.7/r") } }
        delay(1.seconds)
        val request = setup.forwarded.single()
        for (sender in listOf("10.20.0.8" to 5683, "10.20.0.7" to 5684)) {
            val forged = CoapMessage.response(request, CoapCode.CONTENT) {
                type = CoapMessageType.NON
                payload = "forged".encodeToByteArray()
            }
            setup.stack.network.spoof(Endpoint.Udp(sender.first, sender.second), INSIDE, UdpMessageCodec.encode(forged))
        }
        repeat(500) { setup.stack.network.spoof(ProxyFixture.ORIGIN, INSIDE, random.nextBytes(random.nextInt(40))) }
        val real = CoapMessage.response(request, CoapCode.CONTENT) {
            type = CoapMessageType.NON
            messageId = 9
            payload = "real".encodeToByteArray()
        }
        setup.stack.network.spoof(ProxyFixture.ORIGIN, INSIDE, UdpMessageCodec.encode(real))
        assertEquals("real", raw.receive().let { if (it.code == CoapCode.EMPTY) raw.receive() else it }.payloadAsText())
        setup.assertIdle()
    }

    /** Requests of random options and targets: each is answered or ignored, none is an error of the proxy's own. */
    @Test
    fun randomRequestsNeitherFailNorStay() = runTest {
        val setup = proxied()
        setup.origin { resource("r") { get { CoapResponse.content("ok") } } }
        val random = Random(20_261)
        val numbers = (3..9) + (14..17) +
            listOf(1, 11, 12, 19, 21, 23, 27, 28, 31, 35, 39, 60, 252, 258, 292, 2050, 2051)
        val texts = listOf("coap://10.20.0.7/r", "coap", "10.20.0.7", "r", "coap://192.0.2.1/", "coap://10.20.0.9") +
            listOf("COAP", "::1", "/", "")
        for (index in 1..3_000) {
            val message = CoapMessage.request(CoapCode.of(0, random.nextInt(1, 8))) {
                type = if (random.nextBoolean()) CoapMessageType.CON else CoapMessageType.NON
                messageId = index
                token = random.nextBytes(random.nextInt(9))
                options {
                    repeat(random.nextInt(6)) {
                        val number = numbers.random(random)
                        val isText = random.nextInt(3) > 0
                        val bytes = random.nextBytes(random.nextInt(5))
                        add(number, if (isText) texts.random(random).encodeToByteArray() else bytes)
                    }
                    if (random.nextInt(3) > 0) add(35, texts.first().encodeToByteArray())
                }
                payload = random.nextBytes(random.nextInt(30))
            }
            val from = Endpoint.Udp("198.51.100.${index % 200 + 1}", 7000)
            setup.stack.network.spoof(from, PROXY, UdpMessageCodec.encode(message))
        }
        delay(20.minutes)
        assertTrue(setup.reached.all { it is Endpoint.Udp && it.host.startsWith("10.20.") }, "${setup.reached}")
        assertTrue(setup.stack.traffic.none { it.from == PROXY && it.message?.code == CoapCode.INTERNAL_SERVER_ERROR })
        assertTrue(setup.stack.traffic.any { it.from == INSIDE })
        // The observations of clients that never answered ended with their first Confirmable notification, or are
        // still few.
        assertEquals(0, setup.proxy.stats().proxiedExchanges)
        assertEquals(0, setup.upstream.stats().exchanges)
        assertEquals(setup.proxy.stats().observers == 0, setup.proxy.stats().proxiedObservations == 0)
    }
}
