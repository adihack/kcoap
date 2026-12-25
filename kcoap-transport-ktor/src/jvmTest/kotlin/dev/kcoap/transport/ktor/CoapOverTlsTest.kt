package dev.kcoap.transport.ktor

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.transport.PeerIdentity
import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLException
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** CoAP clients and servers over `coaps+tcp` (RFC 8323 §8.2, §9). */
class CoapOverTlsTest {
    private val authority = TestCertificates.authority("kcoap test CA")
    private val server = TestCertificates.issue(authority, "server", dnsNames = listOf("localhost"))
    private val trust = TlsTrust.Anchors(listOf(authority.certificate))

    private fun withScope(block: suspend (CoroutineScope) -> Unit) = real {
        val scope = CoroutineScope(Dispatchers.IO)
        try {
            block(scope)
        } finally {
            scope.cancel()
        }
    }

    /** ADR 0008: `AccessPolicy.Authenticated` admits who TLS authenticated, and a handler sees who it is. */
    @Test
    fun aServerAuthorizesAndSeesAClientByItsCertificate() = withScope { scope ->
        val listener = KtorTlsListener.bind(serverConfig(server.identity(), TlsClientCertificates.Optional(trust)), "127.0.0.1")
        val coap = CoapServer(listOf(listener), scope) {
            resource("open") { get { CoapResponse.content("Hello") } }
            resource("me") {
                access = AccessPolicy.Authenticated
                get {
                    val chain = (peerIdentity as PeerIdentity.Certificate).chain
                    val certificate = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(chain[0])) as X509Certificate
                    CoapResponse.content(certificate.subjectX500Principal.name)
                }
            }
            resource("large") { get { CoapResponse.content(ByteArray(100_000) { (it * 31).toByte() }) } }
        }
        val uri = "coaps+tcp://localhost:${listener.localEndpoint.port}"
        val device = TestCertificates.issue(authority, "device 7", isClient = true)
        val known = CoapClient(listOf(KtorTlsConnector(clientConfig(trust, identity = device.identity()))), scope)
        val anonymous = CoapClient(listOf(KtorTlsConnector(clientConfig(trust))), scope)
        assertEquals("CN=device 7", known.get("$uri/me").payloadAsText())
        assertContentEquals(ByteArray(100_000) { (it * 31).toByte() }, known.get("$uri/large").payload, "in blocks")
        assertEquals("Hello", anonymous.get("$uri/open").payloadAsText())
        assertEquals(CoapCode.UNAUTHORIZED, anonymous.get("$uri/me").code)
        known.close()
        anonymous.close()
        coap.close()
    }

    // The example of docs/guide-client-server.md, "coaps+tcp on the JVM".

    suspend fun secureServer(scope: CoroutineScope, keyStore: KeyStore, password: CharArray, clientCa: X509Certificate, port: Int = 5684): CoapServer {
        val config = TlsServerConfig(
            identity = TlsIdentity(keyStore, password), // the certificate that names this host, its chain and its key
            clientCertificates = TlsClientCertificates.Optional(TlsTrust.Anchors(listOf(clientCa))),
        )
        return CoapServer(listOf(KtorTlsListener.bind(config, port = port)), scope) {
            resource("time") { get { CoapResponse.content("12:00") } } // for everybody
            resource("door") {
                access = AccessPolicy { subjectOf(it.peerIdentity) == "CN=gate" } // for one client
                put { CoapResponse.changed() }
            }
        }
    }

    fun subjectOf(identity: PeerIdentity): String? = (identity as? PeerIdentity.Certificate)?.let {
        val certificate = CertificateFactory.getInstance("X.509").generateCertificate(it.chain[0].inputStream())
        (certificate as X509Certificate).subjectX500Principal.name
    }

    fun secureClient(scope: CoroutineScope, serverCa: X509Certificate, keyStore: KeyStore, password: CharArray): CoapClient {
        val config = TlsClientConfig(
            trust = TlsTrust.Anchors(listOf(serverCa)), // without it, the platform's trust store
            identity = TlsIdentity(keyStore, password), // for servers that ask for a certificate
        )
        return CoapClient(listOf(KtorTlsConnector(config)), scope)
    }

    @Test
    fun theGuidesExampleWorks() = withScope { scope ->
        // The guide's server is on port 5684, which needs none (RFC 8323 §8.2); this one is where a port is free.
        assumeAlpn()
        val password = "secret".toCharArray()
        fun client(name: String) =
            secureClient(scope, authority.certificate, TestCertificates.issue(authority, name, isClient = true).keyStore(password), password)
        val port = ServerSocket(0).use { it.localPort }
        val coap = secureServer(scope, server.keyStore(password), password, authority.certificate, port)
        val gate = client("gate")
        val other = client("window")
        assertEquals("12:00", other.get("coaps+tcp://localhost:$port/time").payloadAsText())
        assertEquals(CoapCode.CHANGED, gate.put("coaps+tcp://localhost:$port/door", "open".encodeToByteArray()).code)
        assertEquals(CoapCode.UNAUTHORIZED, other.put("coaps+tcp://localhost:$port/door", "open".encodeToByteArray()).code)
        gate.close()
        other.close()
        coap.close()
    }

    /** RFC 8323 §5.5: a client that closes says so with a Release, which arrives before the end of the TLS stream. */
    @Test
    fun rfc8323Section5_5TheReleaseArrivesBeforeCloseNotify() = withScope { scope ->
        val requested = CompletableDeferred<Unit>()
        val received = CompletableDeferred<ByteArray>()
        // A server that sends its CSM, answers nothing, and collects what comes until close_notify.
        val peer = TlsEchoServer(listOf(server.certificate), server.keys.private) { socket ->
            socket.outputStream.write(byteArrayOf(0x00, 0xE1.toByte()))
            var bytes = ByteArray(0)
            while (true) {
                val next = try {
                    socket.inputStream.read()
                } catch (e: IOException) {
                    if (TlsHere.sendsCloseNotify) throw e else -1
                }
                if (next < 0) break
                bytes += next.toByte()
                if (bytes.takeLast(4) == "last".encodeToByteArray().toList()) requested.complete(Unit)
            }
            received.complete(bytes)
        }
        val client = CoapClient(listOf(KtorTlsConnector(clientConfig(trust))), scope)
        val request = scope.launch { runCatching { client.get("coaps+tcp://localhost:${peer.port}/last") } }
        requested.await()
        client.close()
        request.join()
        // The JDK would have thrown for a stream without close_notify, and nothing would have been received.
        val bytes = received.await().toList()
        val release = 0xE4.toByte()
        val afterRequest = bytes.drop(bytes.windowed(4).indexOf("last".encodeToByteArray().toList()) + 4)
        assertTrue(release in afterRequest, "7.04 in $afterRequest")
        assertEquals(emptyList(), peer.failures.toList())
        peer.close()
    }

    /** RFC 8446 §6.2: what the server refuses the client for is in the reason of the request's failure. */
    @Test
    fun theAlertOfAServerThatRequiresACertificateReachesTheCaller() = withScope { scope ->
        val listener = KtorTlsListener.bind(serverConfig(server.identity(), TlsClientCertificates.Required(trust)), "127.0.0.1")
        val coap = CoapServer(listOf(listener), scope) { }
        val client = CoapClient(listOf(KtorTlsConnector(clientConfig(trust))), scope)
        val error = assertFailsWith<CoapException> { client.get("coaps+tcp://localhost:${listener.localEndpoint.port}/") }
        assertEquals(CoapException.Reason.CONNECTION_CLOSED, error.reason)
        // TLS 1.2 has no such alert (RFC 5246 §7.4.6).
        assertTrue(error.isAlert(if ("TLSv1.3" in TlsHere.versions) "certificate_required" else "handshake_failure"), "$error")
        client.close()
        coap.close()
    }

    /** A server that is plain TCP, or that is no server at all, fails the request with a TLS error. */
    @Test
    fun aServerWithoutTlsFailsTheRequest() = withScope { scope ->
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { plain ->
            thread(isDaemon = true) {
                plain.accept().use {
                    // Closed with a ClientHello unread, the connection would be reset, and the answer perhaps lost.
                    it.getInputStream().read(ByteArray(8192))
                    it.getOutputStream().write(byteArrayOf(0x00, 0xE1.toByte(), 0, 0, 0, 0))
                }
            }
            val client = CoapClient(listOf(KtorTlsConnector(clientConfig(trust))), scope)
            val error = assertFailsWith<CoapException> { client.get("coaps+tcp://localhost:${plain.localPort}/") }
            assertTrue(generateSequence<Throwable>(error) { it.cause }.any { it is SSLException }, "$error")
            client.close()
        }
    }
}
