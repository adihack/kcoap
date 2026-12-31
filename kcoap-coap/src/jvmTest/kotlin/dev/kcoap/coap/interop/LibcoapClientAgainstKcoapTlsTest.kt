package dev.kcoap.coap.interop

import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.transport.PeerIdentity
import dev.kcoap.transport.ktor.KtorTlsListener
import dev.kcoap.transport.ktor.TlsClientCertificates
import dev.kcoap.transport.ktor.TlsServerConfig
import dev.kcoap.transport.ktor.TlsTrust
import java.io.File
import java.nio.file.Files
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import kotlin.random.Random
import kotlin.test.assertContentEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance

/**
 * libcoap's `coap-client`, with OpenSSL 3, against a kcoap server over `coaps+tcp` (RFC 8323 §8.2, §9.1) through
 * `KtorTlsListener`. The certificates come from openssl in libcoap's image. The ports are not 5684, so libcoap has to
 * offer the ALPN protocol `coap`. Skipped when docker or the `kcoap/libcoap` image is missing.
 */
@Tag("interop")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class LibcoapClientAgainstKcoapTlsTest {
    private val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val directory: File = Files.createTempDirectory("kcoap-interop").toFile()
    private val large: ByteArray = Random(8).let { random -> ByteArray(20_000) { ('a' + random.nextInt(26)).code.toByte() } }
    private val servers = mutableListOf<CoapServer>()

    @Volatile
    private var stored: ByteArray = ByteArray(0)

    /** A server that asks nobody for a certificate, and one that serves only clients with one of the test's authority. */
    private lateinit var open: String
    private lateinit var strict: String

    @BeforeAll
    fun startServers() {
        assumeTrue(Libcoap.isAvailable, "docker or ${Libcoap.IMAGE} not available")
        Libcoap.certificates(directory, "DNS:${Libcoap.LOOPBACK_NAME}")
        File(directory, "large").writeBytes(large)
        val authority = TlsTrust.Anchors(listOf(certificateOf(file("ca.pem"))))
        open = start(TlsClientCertificates.NotRequested)
        strict = start(TlsClientCertificates.Required(authority))
    }

    private fun file(name: String): String = File(directory, name).readText()

    private fun start(clientCertificates: TlsClientCertificates): String = runBlocking {
        val identity = tlsIdentityOf(key = file("server.key"), certificate = file("server.pem"))
        val listener = KtorTlsListener.bind(TlsServerConfig(identity, clientCertificates), host = "127.0.0.1")
        servers += CoapServer(listOf(listener), scope) {
            resource("whoami") { get { CoapResponse.content(nameOf(peerIdentity)) } }
            resource("large") { get { CoapResponse.content(large) } }
            resource("store") {
                put {
                    stored = payload
                    CoapResponse.changed()
                }
            }
        }
        "coaps+tcp://${Libcoap.LOOPBACK_NAME}:${listener.localEndpoint.port}"
    }

    private fun nameOf(identity: PeerIdentity): String = when (identity) {
        is PeerIdentity.Certificate -> (
            CertificateFactory.getInstance("X.509").generateCertificate(identity.chain[0].inputStream()) as X509Certificate
            ).subjectX500Principal.name
        else -> "nobody"
    }

    @AfterAll
    fun stopServers() {
        runBlocking { servers.forEach { it.close() } }
        scope.cancel()
        directory.deleteRecursively()
    }

    private fun client(vararg arguments: String): Libcoap.Result =
        Libcoap.client("-B", "10", "-v", "6", *arguments, mount = directory)

    /** RFC 8323 §9.1, Certificate mode: libcoap checks the server's certificate and is served on the connection. */
    @Test
    fun rfc8323Section9_1GetsAndPutsOverTls() {
        val name = client("-C", "/data/ca.pem", "$open/whoami")
        assertTrue(":: 'nobody'" in name.stdout, "$name")

        val put = client("-C", "/data/ca.pem", "-m", "put", "-f", "/data/large", "$open/store")
        assertContentEquals(large, stored, "$put")
        val get = client("-C", "/data/ca.pem", "-o", "/data/received", "$open/large")
        assertContentEquals(large, File(directory, "received").readBytes(), "$get")
    }

    /** The certificate libcoap shows is the identity the handler sees. */
    @Test
    fun aClientCertificateIsThePeersIdentity() {
        val result = client("-C", "/data/ca.pem", "-c", "/data/client.pem", "-j", "/data/client.key", "$strict/whoami")
        assertTrue(":: 'CN=interop client'" in result.stdout, "$result")
    }

    /** A server that requires a certificate refuses libcoap without one, in the handshake. */
    @Test
    fun aClientWithoutACertificateIsRefusedWhereOneIsRequired() {
        val result = client("-C", "/data/ca.pem", "$strict/whoami")
        assertFalse("nobody" in result.stdout, "$result")
        assertTrue("alert" in result.stdout + result.stderr, "$result")
    }

    /** libcoap refuses kcoap's certificate when it trusts another authority, and says so with an alert. */
    @Test
    fun libcoapRefusesACertificateOfAnotherAuthority() {
        val result = client("-C", "/data/client.pem", "$open/whoami")
        assertFalse("nobody" in result.stdout, "$result")
        assertTrue("certificate" in result.stdout + result.stderr, "$result")
    }
}
