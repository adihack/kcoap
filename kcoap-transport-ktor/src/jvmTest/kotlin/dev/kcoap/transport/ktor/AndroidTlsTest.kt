package dev.kcoap.transport.ktor

import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import java.net.Socket
import java.util.concurrent.Executors
import javax.net.ssl.SSLSocket
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext

/** KtorTlsConnector and KtorTlsListener over real sockets on the TLS of Android, each with the JDK's on the other side. */
class AndroidTlsTest {
    private val authority = TestCertificates.authority("kcoap test CA")
    private val server = TestCertificates.issue(authority, "server", ipAddresses = listOf("127.0.0.1"))
    private val device = TestCertificates.issue(authority, "device 7", isClient = true)
    private val trust = TlsTrust.Anchors(listOf(authority.certificate))

    /**
     * On a thread that must not wait, as an application's main thread: the JDK's engine hands the work with certificates
     * and keys over, and Android's does it in the call that gets the peer's record.
     */
    @Test
    fun certificatesAreCheckedOnAnotherThreadThanTheCallers() = real {
        for (tls in PlatformTls.here) for (version in TlsHere.versions) {
            TlsEchoServer(listOf(server.certificate), server.keys.private, arrayOf(version)).use { echo ->
                var checkedOn: Thread? = null
                val pinner = CertificatePinner { _, _ -> true.also { checkedOn = Thread.currentThread() } }
                val connector = KtorTlsConnector(clientConfig(trust, pinner))
                Executors.newSingleThreadExecutor { Thread(it, "main thread of an app") }.asCoroutineDispatcher().use { main ->
                    withContext(main) {
                        val caller = Thread.currentThread()
                        val connection = tls.asPlatformWhile { connector.connect(Endpoint.Tcp("127.0.0.1", echo.port, usesTls = true)) }
                        assertTrue(assertNotNull(checkedOn) !== caller, "$tls $version")
                        assertEquals(caller, Thread.currentThread())
                        assertIs<ByteStreamConnection>(connection).write(byteArrayOf(1, 2))
                        assertContentEquals(byteArrayOf(1, 2), connection.readExactly(2))
                        connection.close()
                    }
                }
                eventually { assertEquals(version, echo.versions.single()) }
                assertEquals(emptyList(), echo.failures.toList(), "$tls $version")
                connector.close()
            }
        }
    }

    /** RFC 8323 §9.1 in both roles: who the peer is, bytes, and an end that is no cut. */
    @Test
    fun rfc8323Section9_1AndroidIsClientAndServer() = real {
        for (ofClient in PlatformTls.here) for (ofServer in PlatformTls.here) {
            val config = serverConfig(server.identity(), TlsClientCertificates.Required(trust))
            val listener = ofServer.asPlatformWhile { KtorTlsListener.bind(config, "127.0.0.1") }
            val connector = KtorTlsConnector(clientConfig(trust, identity = device.identity()))
            coroutineScope {
                val connecting = async { ofClient.asPlatformWhile { connector.connect(Endpoint.Tcp("127.0.0.1", listener.localEndpoint.port, usesTls = true)) } }
                val accepted = assertIs<ByteStreamConnection>(listener.accept())
                val client = assertIs<ByteStreamConnection>(connecting.await())
                assertEquals(PeerIdentity.Certificate(listOf(device.certificate.encoded, authority.certificate.encoded)), accepted.peerIdentity)
                assertEquals(PeerIdentity.Certificate(listOf(server.certificate.encoded, authority.certificate.encoded)), client.peerIdentity)
                client.write(ByteArray(40_000) { it.toByte() })
                assertContentEquals(ByteArray(40_000) { it.toByte() }, accepted.readExactly(40_000))
                accepted.write(byteArrayOf(9))
                assertContentEquals(byteArrayOf(9), client.readExactly(1))
                client.close()
                assertEnds(accepted, "$ofClient client, $ofServer server")
                accepted.close()
            }
            connector.close()
            listener.close()
        }
    }

    /**
     * A client that resumes its session (RFC 5077) does not show its certificate again. A listener that lost sight of it
     * would admit a peer without an identity where it wants one with.
     */
    @Test
    fun aResumedSessionOnAndroidsServerKeepsTheIdentityOfThePeer() = real {
        val config = serverConfig(server.identity(), TlsClientCertificates.Required(trust))
        val listener = PlatformTls.here.last().asPlatformWhile { KtorTlsListener.bind(config, "127.0.0.1") }
        val port = listener.localEndpoint.port
        var checks = 0
        val context = tlsContext(device.identity(), ServerCertificateCheck(trust.trustManager(), "127.0.0.1", { _, _ -> true.also { checks++ } }))
        val identities = List(2) {
            (context.socketFactory.createSocket(Socket("127.0.0.1", port), "localhost", port, true) as SSLSocket).use { client ->
                client.soTimeout = 10_000
                client.enabledProtocols = arrayOf("TLSv1.2")
                if (TlsHere.hasAlpn) client.sslParameters = client.sslParameters.apply { applicationProtocols = arrayOf("coap") }
                client.startHandshake()
                val accepted = assertNotNull(listener.accept())
                accepted.close()
                assertEquals(-1, client.inputStream.read(), "closed, with close_notify")
                accepted.peerIdentity
            }
        }
        assertEquals(1, checks, "the second handshake resumed the session of the first")
        val expected = PeerIdentity.Certificate(listOf(device.certificate.encoded, authority.certificate.encoded))
        assertEquals(listOf<PeerIdentity>(expected, expected), identities)
        listener.close()
    }
}
