package dev.kcoap.devicetests

import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.ktor.KtorTlsConnector
import dev.kcoap.transport.ktor.KtorTlsListener
import dev.kcoap.transport.ktor.TlsClientConfig
import dev.kcoap.transport.ktor.TlsIdentity
import dev.kcoap.transport.ktor.TlsServerConfig
import dev.kcoap.transport.ktor.TlsTrust
import java.security.KeyStore
import java.security.cert.CertificateException
import javax.net.ssl.SSLHandshakeException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope

/**
 * `TlsTrust.Platform` in an app applies its network security configuration, res/xml/network_security_config.xml, to the
 * host of the URI. One server, whose certificate names all three hosts.
 */
class NetworkSecurityConfigTest {
    @Test
    fun theTrustAnchorsOfADomainApplyToIt() = onServer { connector, port ->
        val connection = assertIs<ByteStreamConnection>(connector.connect(Endpoint.Tcp("localhost", port, usesTls = true)))
        connection.write(byteArrayOf(1))
        connection.close()
    }

    @Test
    fun theyDoNotApplyToAnotherHost() = onServer { connector, port ->
        val error = assertFailsWith<SSLHandshakeException> { connector.connect(Endpoint.Tcp("127.0.0.1", port, usesTls = true)) }
        assertTrue(error.isAboutTheCertificate(), "$error")
    }

    @Test
    fun thePinsOfADomainApplyToIt() = onServer { connector, port ->
        val error = assertFailsWith<SSLHandshakeException> { connector.connect(Endpoint.Tcp("ip6-localhost", port, usesTls = true)) }
        assertTrue(error.causes().any { it is CertificateException && "Pin" in it.message.orEmpty() }, "$error")
    }

    private fun Throwable.causes() = generateSequence(this) { it.cause }

    private fun Throwable.isAboutTheCertificate() = causes().any { it is CertificateException }

    private fun onServer(block: suspend (KtorTlsConnector, Int) -> Unit) = real {
        val listener = KtorTlsListener.bind(TlsServerConfig(serverIdentity(), allowsAnyPortWithoutAlpn = true), "::")
        val connector = KtorTlsConnector(TlsClientConfig(TlsTrust.Platform, allowsAnyPortWithoutAlpn = true))
        coroutineScope {
            val accepting = async { listener.accept() }
            try {
                block(connector, listener.localEndpoint.port)
            } finally {
                listener.close()
                accepting.await()?.close()
                connector.close()
            }
        }
    }

    @Test
    fun theHostNamesOfThisTestAreThoseOfTheLoopbackInterface() {
        assertEquals("127.0.0.1", java.net.InetAddress.getByName("localhost").hostAddress)
        assertEquals("::1", java.net.InetAddress.getByName("ip6-localhost").hostAddress)
    }
}

/** The server that the build made a certificate for. */
internal fun serverIdentity(): TlsIdentity {
    val password = "device-tests".toCharArray()
    val keys = KeyStore.getInstance("PKCS12").apply { DeviceTests.app.assets.open("server.p12").use { load(it, password) } }
    return TlsIdentity(keys, password)
}
