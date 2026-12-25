package dev.kcoap.transport.ktor

import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.server.CoapServer
import java.net.Socket
import java.security.Principal
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedKeyManager
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.cancel

private typealias Issuers = Array<out Principal>?

/** The example of `docs/operating.md` that renews the certificate of a `coaps+tcp` server while it runs. */
class RenewedCertificateTest {
    /** Asks [current] at each handshake, so that a renewed certificate serves the next connection. */
    class RenewableKeyManager(@Volatile var current: X509ExtendedKeyManager) : X509ExtendedKeyManager() {
        override fun chooseEngineServerAlias(type: String?, issuers: Issuers, engine: SSLEngine?): String? =
            current.chooseEngineServerAlias(type, issuers, engine)

        override fun getCertificateChain(alias: String?) = current.getCertificateChain(alias)
        override fun getPrivateKey(alias: String?) = current.getPrivateKey(alias)

        // The rest is for clients and for TLS on sockets, neither of which a listener of kcoap asks for.
        override fun chooseServerAlias(type: String?, issuers: Issuers, socket: Socket?): String? = null
        override fun chooseClientAlias(types: Array<out String>?, issuers: Issuers, socket: Socket?): String? = null
        override fun getServerAliases(type: String?, issuers: Issuers): Array<String>? = null
        override fun getClientAliases(type: String?, issuers: Issuers): Array<String>? = null
    }

    @Test
    fun theNextConnectionGetsTheRenewedCertificateAndTheOpenOneGoesOn() = real {
        val scope = CoroutineScope(Dispatchers.IO)
        try {
            val authority = TestCertificates.authority("kcoap test CA")
            fun issue(name: String) = TestCertificates.issue(authority, name, dnsNames = listOf("localhost"))
            val keys = RenewableKeyManager(issue("first").identity().keyManager)
            val listener = KtorTlsListener.bind(TlsServerConfig(TlsIdentity(keys)), "127.0.0.1")
            val server = CoapServer(listOf(listener), scope) {
                resource("hello") { get { CoapResponse.content("Hello") } }
            }
            val uri = "coaps+tcp://localhost:${listener.localEndpoint.port}/hello"
            val seen = mutableListOf<String>()
            val lookAtIt = CertificatePinner { _, chain -> seen.add(chain[0].subjectX500Principal.name) }
            val config = TlsClientConfig(TlsTrust.Anchors(listOf(authority.certificate)), lookAtIt)
            fun client() = CoapClient(listOf(KtorTlsConnector(config)), scope)
            val early = client()
            assertEquals("Hello", early.get(uri).payloadAsText())

            keys.current = issue("second").identity().keyManager
            val late = client()
            assertEquals("Hello", late.get(uri).payloadAsText())
            assertEquals("Hello", early.get(uri).payloadAsText())
            assertEquals(listOf("CN=first", "CN=second"), seen)
            early.close()
            late.close()
            server.close()
        } finally {
            scope.cancel()
        }
    }
}
