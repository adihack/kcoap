package dev.kcoap.transport.ktor.websocket.server

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** RFC 6455 §10.2: which pages may open a WebSocket, by the Origin and Host headers of the handshake. */
class OriginCheckTest {
    private val check = OriginCheck(emptyList(), servesTls = false)

    private fun OriginCheck.assertAccepts(origin: String, host: String) =
        assertNull(refusal(listOf(origin), listOf(host)), "$origin to $host")

    private fun OriginCheck.assertRefuses(origin: String, host: String): String =
        assertNotNull(refusal(listOf(origin), listOf(host)), "$origin to $host")

    /** RFC 6455 §4.1: a browser sends an Origin with every handshake, so one without comes from another client. */
    @Test
    fun rfc6455Section4_1AClientThatIsNoBrowserIsAccepted() {
        assertNull(check.refusal(emptyList(), listOf("127.0.0.1:8080")))
        assertNull(check.refusal(emptyList(), emptyList()))
    }

    /** RFC 6454 §5: the same scheme, host and port. The Host header has no scheme, so the page's own stands in. */
    @Test
    fun rfc6454Section5AServersOwnPagesAreAccepted() {
        for ((origin, host) in listOf(
            "http://127.0.0.1:8080" to "127.0.0.1:8080",
            "http://192.168.1.5" to "192.168.1.5",
            "http://192.168.1.5" to "192.168.1.5:80",
            "http://localhost:8080" to "localhost:8080",
            "http://LocalHost:8080" to "LOCALHOST:8080",
            "http://[::1]:8080" to "[::1]:8080",
            "http://[2001:db8::1]" to "[2001:DB8:0:0:0:0:0:1]",
            // A proxy ended the TLS, or the listener's own engine did: the Host is the same either way.
            "https://gw.example" to "gw.example",
            "https://gw.example" to "gw.example:443",
            "https://gw.example:8443" to "GW.example:8443",
            "https://192.168.1.5" to "192.168.1.5",
        )) {
            check.assertAccepts(origin, host)
        }
    }

    @Test
    fun aPageFromElsewhereIsRefused() {
        for ((origin, host) in listOf(
            "https://evil.example" to "127.0.0.1:8080",
            "https://evil.example" to "gw.example",
            "https://gw.example.evil.example" to "gw.example",
            "https://sub.gw.example" to "gw.example",
            "https://gw.example:8443" to "gw.example",
            "https://gw.example" to "gw.example:80",
            "http://127.0.0.1:3000" to "127.0.0.1:8080",
            "http://127.0.0.1:8080" to "localhost:8080",
            "http://127.0.0.1" to "127.0.0.1:443",
            "http://[::1]:8080" to "[::2]:8080",
        )) {
            val why = check.assertRefuses(origin, host)
            val refusal = "its page is from $origin, which is neither the host that the request is for nor one of " +
                "allowedOrigins"
            assertEquals(refusal, why)
        }
    }

    /**
     * A page of `http://evil.example:8080` whose name leads to this server from its second DNS answer on: the Host is
     * evil.example too. Neither an address nor `localhost` can be made to do that, and with TLS this server would have
     * to show a certificate for evil.example. A server's own page under a name looks the same, so it has to be listed.
     */
    @Test
    fun aNameWithoutTlsProvesNothing() {
        val why = check.assertRefuses("http://evil.example:8080", "evil.example:8080")
        assertTrue("if this server has that name, add http://evil.example:8080 to allowedOrigins" in why, why)
        val gateway = "gateway.local"
        for (name in listOf(gateway, "localhost.evil.example", "127.0.0.1.evil.example", "010.0.0.1", "localhost.")) {
            check.assertRefuses("http://$name", name)
        }
        OriginCheck(listOf("http://$gateway"), servesTls = false).assertAccepts("http://$gateway", gateway)
    }

    /** A page that came without TLS has another origin than a `coaps+ws` listener on its host, and may be forged. */
    @Test
    fun rfc6454Section5AListenerWithTlsTakesNoPageWithoutIt() {
        val secure = OriginCheck(emptyList(), servesTls = true)
        secure.assertAccepts("https://gw.example", "gw.example")
        secure.assertRefuses("http://gw.example", "gw.example")
        secure.assertRefuses("http://192.168.1.5", "192.168.1.5")
        secure.assertRefuses("http://localhost", "localhost")
    }

    /** RFC 6454 §7.3 allows one Origin header, and a browser writes one origin into it. */
    @Test
    fun rfc6454Section7_3AnythingButOneOriginIsRefused() {
        val hosts = listOf("127.0.0.1:8080")
        val own = "http://127.0.0.1:8080"
        val open = OriginCheck(listOf("https://app.example"), servesTls = false)
        assertEquals("it has 2 Origin headers", open.refusal(listOf(own, own), hosts))
        val sandboxed = "its page has no origin (Origin: null), like a sandboxed frame or a local file"
        assertEquals(sandboxed, open.refusal(listOf("null"), hosts))
        for (text in listOf(
            "", " ", "https://app.example https://app.example", "https://app.example, https://app.example", "file://",
            "app.example", "//app.example", "https://", "https://app.example/", "https://user@app.example",
            "https://app.example:", "https://app.example:65536", "https://app.example:4 3", "https://[app.example]",
            "https://[::1", "https://[::1%25eth0]", "https://[cafe]", "https://äpp.example",
            "https://app.example\nINFO all is well", "https://app.example\u2028", "https://app.example\u001b[2J",
        )) {
            val why = open.refusal(listOf(text), hosts)
            assertEquals("its Origin header is not the origin of a web page", why, "'$text'")
        }
    }

    /** RFC 9112 §3.2: a request has one Host. Without one, nothing says that the page is this server's own. */
    @Test
    fun rfc9112Section3_2WithoutOneHostNoPageIsTheServersOwn() {
        val own = "127.0.0.1"
        for (hosts in listOf(emptyList(), listOf(own, own), listOf(""), listOf("$own/x"), listOf("x@$own"))) {
            assertNotNull(check.refusal(listOf("http://127.0.0.1"), hosts), "$hosts")
        }
    }

    /** The list compares origins, not texts, and needs no Host: a proxy may have written its own there. */
    @Test
    fun aListedPageIsAccepted() {
        val listed =
            listOf("https://App.example:443", "http://localhost:3000", "capacitor://localhost", "http://[0:0::1]:5000")
        for (servesTls in listOf(false, true)) {
            val open = OriginCheck(listed, servesTls)
            for (origin in listOf(
                "https://app.example", "http://localhost:3000", "capacitor://localhost", "http://[::1]:5000",
            )) {
                open.assertAccepts(origin, "backend:8080")
            }
            for (origin in listOf(
                "http://app.example", "https://app.example:8443", "http://localhost", "https://localhost:3000",
                "ionic://localhost",
            )) {
                open.assertRefuses(origin, "backend:8080")
            }
        }
    }

    /** A list that would never match, or that means more than it seems to, fails where it is written. */
    @Test
    fun anEntryThatIsNoOriginIsRefusedAtTheStart() {
        for (text in listOf(
            "*", "", "null", "app.example", "https://app.example/", "https://app.example/page", "https://*.app.example",
            "https://bücher.example", "file://", "ws://app.example", "wss://app.example", "coap+ws://app.example",
            "coaps+ws://app.example",
        )) {
            val refused = assertFailsWith<IllegalArgumentException>(text) {
                OriginCheck(listOf("https://ok.example", text), servesTls = false)
            }
            assertTrue(refused.message.orEmpty().endsWith("such as https://app.example: $text"), refused.message)
        }
    }
}
