package dev.kcoap.transport.ktor

import dev.kcoap.coap.stack.CoapException
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import java.io.IOException
import java.net.BindException
import java.net.InetAddress
import java.net.ServerSocket
import java.security.MessageDigest
import java.security.cert.CertificateExpiredException
import java.security.cert.X509Certificate
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/**
 * KtorTlsConnector against a server on the JDK's TLS sockets: what TLS authenticates, what reaches the server, and
 * every way a server is refused before a byte of CoAP goes out.
 */
class KtorTlsConnectorTest {
    private fun real(block: suspend () -> Unit) = runBlocking(Dispatchers.IO) { withTimeout(20.seconds) { block() } }

    private val authority = TestCertificates.authority("kcoap test CA")

    private fun anchoredTo(vararg anchors: X509Certificate, pinner: CertificatePinner? = null) =
        KtorTlsConnector(clientConfig(TlsTrust.Anchors(anchors.toList()), pinner))

    private fun serverFor(
        issued: TestCertificates.Issued,
        vararg intermediates: X509Certificate,
        protocols: Array<String> = TlsHere.versions.toTypedArray(),
    ) = TlsEchoServer(listOf(issued.certificate) + intermediates, issued.keys.private, protocols)

    private fun Throwable.causes(): List<Throwable> = generateSequence(this) { it.cause }.toList()

    private fun Throwable.mentions(text: String): Boolean = causes().any { text in it.message.orEmpty() }

    /** RFC 8323 §9.1, Certificate mode: bytes travel, and the connection reports the validated path. */
    @Test
    fun rfc8323Section9_1BytesTravelOverTlsAndThePeerIsTheValidatedChain() = real {
        val leaf = TestCertificates.issue(authority, "server", ipAddresses = listOf("127.0.0.1"))
        serverFor(leaf).use { server ->
            val connector = anchoredTo(authority.certificate)
            try {
                val peer = Endpoint.Tcp("127.0.0.1", server.port, usesTls = true)
                val connection = assertIs<ByteStreamConnection>(connector.connect(peer))
                assertEquals(peer, connection.remote)
                assertEquals(PeerIdentity.Certificate(listOf(leaf.certificate.encoded, authority.certificate.encoded)), connection.peerIdentity)

                connection.write(ByteArray(5000) { it.toByte() })
                assertContentEquals(ByteArray(5000) { it.toByte() }, connection.readExactly(5000))
                connection.close()
                connection.close()
                assertEquals(listOf<String?>(null), server.serverNames.toList(), "RFC 6066 §3: no IP literal as server name")
                assertTrue(server.cipherSuites.single() in TLS_CIPHER_SUITES, "RFC 9325 §4.2: ${server.cipherSuites}")
            } finally {
                connector.close()
            }
        }
    }

    /** RFC 6066 §3 and RFC 9525 §6.3: a host name goes out as SNI and is matched against the DNS names. */
    @Test
    fun aHostNameIsSentAsServerNameAndMatchedAgainstTheDnsNames() = real {
        val leaf = TestCertificates.issue(authority, "server", dnsNames = listOf("device.example"))
        serverFor(leaf).use { server ->
            val lookup = HostLookup { listOf(IpAddress.parse("127.0.0.1")!!) }
            val connector = KtorTlsConnector(clientConfig(TlsTrust.Anchors(listOf(authority.certificate))), lookup)
            try {
                connector.connect(Endpoint.Tcp("Device.Example", server.port, usesTls = true)).close()
                eventually { assertEquals(listOf<String?>("device.example"), server.serverNames.toList()) }
            } finally {
                connector.close()
            }
        }
    }

    /** Whichever address answers, the certificate is checked against the name. */
    @Test
    fun theNextAddressOfANameIsTriedAndTheCertificateMustNameTheHost() = real {
        val leaf = TestCertificates.issue(authority, "server", dnsNames = listOf("device.example"))
        var open = serverFor(leaf)
        while (!ipv6Refuses(open.port)) {
            open.close()
            open = serverFor(leaf)
        }
        open.use { server ->
            // The server is on 127.0.0.1 only, so ::1 refuses.
            val lookup = HostLookup { listOf("::1", "127.0.0.1").map { IpAddress.parse(it)!! } }
            val connector = KtorTlsConnector(
                clientConfig(TlsTrust.Anchors(listOf(authority.certificate))),
                lookup,
            )
            try {
                val peer = Endpoint.Tcp("device.example", server.port, usesTls = true)
                val connection = connector.connect(peer)
                assertEquals<Endpoint>(peer, connection.remote)
                connection.close()
                eventually { assertEquals(listOf<String?>("device.example"), server.serverNames.toList()) }
                assertFailsWith<SSLException> { connector.connect(Endpoint.Tcp("other.example", server.port, usesTls = true)) }
            } finally {
                connector.close()
            }
        }
    }

    @Test
    fun anUnknownHostIsUnresolved() = real {
        val connector = KtorTlsConnector(TlsClientConfig(), HostLookup { emptyList() })
        try {
            val failure = assertFailsWith<CoapException> { connector.connect(Endpoint.Tcp("nosuch.example", 5684, usesTls = true)) }
            assertEquals(CoapException.Reason.UNRESOLVED_HOST, failure.reason)
        } finally {
            connector.close()
        }
    }

    /** The server sends its intermediate; the path runs through it to the trusted root. */
    @Test
    fun theChainRunsThroughTheIntermediateTheServerSends() = real {
        val intermediate = TestCertificates.issue(authority, "kcoap test intermediate", isAuthority = true)
        val leaf = TestCertificates.issue(intermediate, "server", ipAddresses = listOf("127.0.0.1"))
        serverFor(leaf, intermediate.certificate).use { server ->
            val chains = mutableListOf<List<X509Certificate>>()
            val connector = anchoredTo(authority.certificate, pinner = { host, chain ->
                assertEquals("127.0.0.1", host)
                chains += chain
                true
            })
            try {
                val connection = connector.connect(Endpoint.Tcp("127.0.0.1", server.port, usesTls = true))
                val expected = listOf(leaf.certificate, intermediate.certificate, authority.certificate)
                assertEquals(listOf(expected), chains)
                assertEquals(PeerIdentity.Certificate(expected.map { it.encoded }), connection.peerIdentity)
                connection.close()
            } finally {
                connector.close()
            }
        }
    }

    /** A trust anchor need not be a root: an intermediate, or a device's self-signed certificate, trusted as itself. */
    @Test
    fun anIntermediateOrASelfSignedCertificateCanBeTheTrustAnchor() = real {
        val intermediate = TestCertificates.issue(authority, "kcoap test intermediate", isAuthority = true)
        val leaf = TestCertificates.issue(intermediate, "server", ipAddresses = listOf("127.0.0.1"))
        serverFor(leaf, intermediate.certificate).use { server ->
            val connector = anchoredTo(intermediate.certificate)
            try {
                val connection = connector.connect(Endpoint.Tcp("127.0.0.1", server.port, usesTls = true))
                assertEquals(PeerIdentity.Certificate(listOf(leaf.certificate.encoded, intermediate.certificate.encoded)), connection.peerIdentity)
                connection.close()
            } finally {
                connector.close()
            }
        }
        val device = TestCertificates.selfSigned("device", ipAddresses = listOf("127.0.0.1"))
        serverFor(device).use { server ->
            val connector = anchoredTo(device.certificate)
            try {
                val connection = connector.connect(Endpoint.Tcp("127.0.0.1", server.port, usesTls = true))
                assertEquals(PeerIdentity.Certificate(listOf(device.certificate.encoded)), connection.peerIdentity)
                connection.close()
            } finally {
                connector.close()
            }
        }
    }

    /** A certificate no trusted authority issued is refused, by the platform store and by other anchors. */
    @Test
    fun aCertificateFromAnUntrustedAuthorityIsRefused() = real {
        val leaf = TestCertificates.issue(authority, "server", ipAddresses = listOf("127.0.0.1"))
        serverFor(leaf).use { server ->
            val peer = Endpoint.Tcp("127.0.0.1", server.port, usesTls = true)
            val platform = KtorTlsConnector(clientConfig(TlsTrust.Platform))
            val other = anchoredTo(TestCertificates.authority("another CA").certificate)
            try {
                assertFailsWith<SSLException> { platform.connect(peer) }
                assertFailsWith<SSLException> { other.connect(peer) }
            } finally {
                platform.close()
                other.close()
            }
        }
    }

    /** RFC 9525 §6.4 and §2: an IP literal must be an iPAddress entry; neither a DNS name nor the Common Name will do. */
    @Test
    fun rfc9525Section6ACertificateThatDoesNotNameTheHostIsRefused() = real {
        val cases = listOf(
            TestCertificates.issue(authority, "server", dnsNames = listOf("coap.example.org")),
            TestCertificates.issue(authority, "127.0.0.1"),
            TestCertificates.issue(authority, "server", dnsNames = listOf("127.0.0.1")),
            TestCertificates.issue(authority, "server", ipAddresses = listOf("127.0.0.2")),
        )
        for (leaf in cases) {
            serverFor(leaf).use { server ->
                val connector = anchoredTo(authority.certificate)
                try {
                    val error = assertFailsWith<SSLException> { connector.connect(Endpoint.Tcp("127.0.0.1", server.port, usesTls = true)) }
                    assertTrue(error.mentions("does not name 127.0.0.1"), "$leaf: ${error.causes()}")
                } finally {
                    connector.close()
                }
            }
        }
    }

    /** RFC 7469 §2.4 pins: the hook sees the validated path, and a refusal or a failure ends the handshake. */
    @Test
    fun thePinnerCanAcceptOrRefuseTheValidatedChain() = real {
        val leaf = TestCertificates.issue(authority, "server", ipAddresses = listOf("127.0.0.1"))
        fun pin(certificate: X509Certificate) = MessageDigest.getInstance("SHA-256").digest(certificate.publicKey.encoded)
        serverFor(leaf).use { server ->
            val peer = Endpoint.Tcp("127.0.0.1", server.port, usesTls = true)
            suspend fun connectWith(pinner: CertificatePinner): Result<Unit> {
                val connector = anchoredTo(authority.certificate, pinner = pinner)
                return try {
                    runCatching { connector.connect(peer).close() }
                } finally {
                    connector.close()
                }
            }
            assertTrue(connectWith(CertificatePinner.publicKeySha256(listOf(pin(leaf.certificate)))).isSuccess)
            assertTrue(connectWith(CertificatePinner.publicKeySha256(listOf(ByteArray(32), pin(authority.certificate)))).isSuccess)

            val wrong = connectWith(CertificatePinner.publicKeySha256(listOf(ByteArray(32)))).exceptionOrNull()
            assertIs<SSLException>(wrong)
            assertTrue(wrong.mentions("pinner refused the chain of 127.0.0.1"), "${wrong.causes()}")

            val failing = connectWith { _, _ -> error("pin store unavailable") }.exceptionOrNull()
            assertIs<SSLException>(failing)
            assertTrue(failing.mentions("pinner failed for 127.0.0.1") && failing.mentions("pin store unavailable"), "${failing.causes()}")
        }
    }

    /** RFC 8323 §8.2: on a port other than 5684 a server that does not select `coap` is refused, unless that is allowed. */
    @Test
    fun rfc8323Section8_2AServerThatDoesNotSelectCoapIsRefusedUnlessAllowed() = real {
        assumeAlpn()
        val leaf = TestCertificates.issue(authority, "server", ipAddresses = listOf("127.0.0.1"))
        val trust = TlsTrust.Anchors(listOf(authority.certificate))
        TlsEchoServer(listOf(leaf.certificate), leaf.keys.private, applicationProtocols = emptyList()).use { server ->
            val peer = Endpoint.Tcp("127.0.0.1", server.port, usesTls = true)
            val strict = KtorTlsConnector(TlsClientConfig(trust))
            val lenient = KtorTlsConnector(TlsClientConfig(trust, allowsAnyPortWithoutAlpn = true))
            try {
                val error = assertFailsWith<SSLHandshakeException> { strict.connect(peer) }
                assertTrue("did not select the ALPN protocol `coap`" in error.message.orEmpty(), error.message)
                val connection = assertIs<ByteStreamConnection>(lenient.connect(peer))
                connection.write(byteArrayOf(1))
                assertContentEquals(byteArrayOf(1), connection.readExactly(1))
                connection.close()
                eventually { assertEquals(listOf("", ""), server.negotiated.toList()) }
            } finally {
                strict.close()
                lenient.close()
            }
        }
    }

    /** RFC 7301 §3.2, RFC 8323 §8.2: a server that knows other protocols only says so, and the client closes. */
    @Test
    fun rfc7301Section3_2AServerForOtherProtocolsRefusesTheHandshake() = real {
        assumeJdk("a server on Conscrypt goes on without a protocol where it should send the alert")
        val leaf = TestCertificates.issue(authority, "server", ipAddresses = listOf("127.0.0.1"))
        for (version in TlsHere.versions) {
            TlsEchoServer(listOf(leaf.certificate), leaf.keys.private, arrayOf(version), applicationProtocols = listOf("h2")).use { server ->
                val connector = KtorTlsConnector(TlsClientConfig(TlsTrust.Anchors(listOf(authority.certificate)), allowsAnyPortWithoutAlpn = true))
                try {
                    val error = assertFailsWith<SSLException> { connector.connect(Endpoint.Tcp("127.0.0.1", server.port, usesTls = true)) }
                    assertTrue(error.mentions("no_application_protocol"), "$version: ${error.causes()}")
                } finally {
                    connector.close()
                }
            }
        }
    }

    /** RFC 8323 §8.2: on port 5684 a server without ALPN implies coaps+tcp. Only where this test can listen there. */
    @Test
    fun rfc8323Section8_2AServerOnPort5684NeedsNoAlpn() = real {
        val leaf = TestCertificates.issue(authority, "server", ipAddresses = listOf("127.0.0.1"))
        val server = try {
            TlsEchoServer(listOf(leaf.certificate), leaf.keys.private, atPort = 5684, applicationProtocols = emptyList())
        } catch (e: BindException) {
            return@real
        }
        server.use {
            for (alpn in listOf(Alpn.Platform, Alpn(null, null))) {
                val connector = KtorTlsConnector(TlsClientConfig(TlsTrust.Anchors(listOf(authority.certificate))), HostLookup(), alpn)
                connector.connect(Endpoint.Tcp("127.0.0.1", 5684, usesTls = true)).close()
                connector.close()
            }
            assertEquals(2, server.accepted)
        }
    }

    /** As on Android before API level 29: other ports are refused before connecting, unless that is allowed. */
    @Test
    fun aPlatformWithoutAlpnReachesOtherPortsOnlyWhenAllowed() = real {
        val leaf = TestCertificates.issue(authority, "server", ipAddresses = listOf("127.0.0.1"))
        val trust = TlsTrust.Anchors(listOf(authority.certificate))
        serverFor(leaf).use { server ->
            val peer = Endpoint.Tcp("127.0.0.1", server.port, usesTls = true)
            val strict = KtorTlsConnector(TlsClientConfig(trust), HostLookup(), Alpn(null, null))
            val lenient = KtorTlsConnector(TlsClientConfig(trust, allowsAnyPortWithoutAlpn = true), HostLookup(), Alpn(null, null))
            try {
                val error = assertFailsWith<IllegalArgumentException> { strict.connect(peer) }
                assertTrue("needs ALPN `coap` (RFC 8323 §8.2)" in error.message.orEmpty(), error.message)
                assertEquals(0, server.accepted, "nothing was sent")
                lenient.connect(peer).close()
                eventually { assertEquals(listOf(""), server.negotiated.toList()) }
            } finally {
                strict.close()
                lenient.close()
            }
        }
        assertNull(Alpn.find(String::class.java, "getApplicationProtocol"))
    }

    /** RFC 9325 §3.1.1: both versions, with either kind of certificate, and the protocol is settled in each. */
    @Test
    fun tls12AndTls13WorkWithEcdsaAndRsaCertificates() = real {
        val rsaAuthority = TestCertificates.authority("kcoap test RSA CA", isRsa = true)
        val names = listOf("127.0.0.1")
        val leaves = listOf(TestCertificates.issue(authority, "server", ipAddresses = names), TestCertificates.issue(rsaAuthority, "server", ipAddresses = names, isRsa = true))
        val connector = anchoredTo(authority.certificate, rsaAuthority.certificate)
        try {
            for (leaf in leaves) for (version in TlsHere.versions) {
                serverFor(leaf, protocols = arrayOf(version)).use { server ->
                    val connection = assertIs<ByteStreamConnection>(connector.connect(Endpoint.Tcp("127.0.0.1", server.port, usesTls = true)))
                    connection.write(byteArrayOf(1, 2, 3))
                    assertContentEquals(byteArrayOf(1, 2, 3), connection.readExactly(3))
                    connection.close()
                    assertEquals(listOf(version to if (TlsHere.hasAlpn) "coap" else ""), server.versions.zip(server.negotiated))
                }
            }
        } finally {
            connector.close()
        }
    }

    @Test
    fun aServerWithOlderVersionsOnlyIsRefused() = real {
        // The JDK has turned TLS 1.1 off, so a server that wants nothing else is written by hand: a ServerHello for it.
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            thread(isDaemon = true) {
                server.accept().use { socket ->
                    socket.getInputStream().read(ByteArray(4096))
                    val hello = byteArrayOf(2, 0, 0, 38, 3, 2) + ByteArray(32) + byteArrayOf(0, 0xC0.toByte(), 0x13, 0)
                    socket.getOutputStream().write(byteArrayOf(22, 3, 2, 0, hello.size.toByte()) + hello)
                    socket.getInputStream().read(ByteArray(4096))
                }
            }
            val connector = anchoredTo(authority.certificate)
            try {
                assertFailsWith<SSLException> { connector.connect(Endpoint.Tcp("127.0.0.1", server.localPort, usesTls = true)) }
            } finally {
                connector.close()
            }
        }
    }

    @Test
    fun anExpiredCertificateIsRefused() = real {
        val leaf = TestCertificates.issue(authority, "server", ipAddresses = listOf("127.0.0.1"), validDays = 0)
        for (version in TlsHere.versions) serverFor(leaf, protocols = arrayOf(version)).use { server ->
            val connector = anchoredTo(authority.certificate)
            try {
                val error = assertFailsWith<SSLHandshakeException> { connector.connect(Endpoint.Tcp("127.0.0.1", server.port, usesTls = true)) }
                assertTrue(error.causes().any { it is CertificateExpiredException }, "${error.causes()}")
            } finally {
                connector.close()
            }
            // The server learns why, by a fatal alert (RFC 8446 §6.2).
            eventually { assertTrue(server.failures.any { it.isAlert("certificate") }, "$version: ${server.failures}") }
        }
    }

    /** RFC 8446 §4.4.2.4: a client certificate is sent to a server that asks for one, with either version. */
    @Test
    fun aClientCertificateIsShownToAServerThatAsksForOne() = real {
        val leaf = TestCertificates.issue(authority, "server", ipAddresses = listOf("127.0.0.1"))
        val client = TestCertificates.issue(authority, "client", isClient = true)
        for (version in TlsHere.versions) {
            TlsEchoServer(listOf(leaf.certificate), leaf.keys.private, arrayOf(version), clientAnchor = authority.certificate).use { server ->
                val peer = Endpoint.Tcp("127.0.0.1", server.port, usesTls = true)
                val trust = TlsTrust.Anchors(listOf(authority.certificate))
                val known = KtorTlsConnector(clientConfig(trust, identity = client.identity()))
                val anonymous = KtorTlsConnector(clientConfig(trust))
                try {
                    val connection = assertIs<ByteStreamConnection>(known.connect(peer))
                    connection.write(byteArrayOf(7))
                    assertContentEquals(byteArrayOf(7), connection.readExactly(1))
                    connection.close()
                    // In TLS 1.3 the client is done before the server has judged it, so the alert comes with the first read.
                    val error = assertFailsWith<IOException> {
                        assertIs<ByteStreamConnection>(anonymous.connect(peer)).read(ByteArray(1), 0, 1)
                    }
                    val alert = if (version == "TLSv1.3") "certificate_required" else "handshake_failure"
                    // This server on Conscrypt closes with the client's messages unread, and the reset can overtake the alert.
                    val isReset = TlsHere.isAndroid && "reset" in error.message.orEmpty()
                    assertTrue(error.isAlert(alert) || isReset, "$version: ${error.causes()}")
                } finally {
                    known.close()
                    anonymous.close()
                }
            }
        }
    }

    @Test
    fun onlyCoapsTcpPeersAreReached() = real {
        val connector = KtorTlsConnector()
        try {
            assertEquals(setOf(CoapScheme.COAPS_TCP), connector.schemes)
            assertEquals(TlsClientConfig.Default, connector.config)
            assertFailsWith<IllegalArgumentException> { connector.connect(Endpoint.Tcp("127.0.0.1", 5684)) }
            assertFailsWith<IllegalArgumentException> { connector.connect(Endpoint.WebSocket.of("127.0.0.1", 443, usesTls = true)) }
            assertEquals("KtorTlsConnector", connector.toString())
        } finally {
            connector.close()
        }
    }

    @Test
    fun theConfigurationChecksWhatItIsGiven() {
        assertFailsWith<IllegalArgumentException> { TlsTrust.Anchors(emptyList()) }
        assertFailsWith<IllegalArgumentException> { CertificatePinner.publicKeySha256(emptyList()) }
        assertFailsWith<IllegalArgumentException> { CertificatePinner.publicKeySha256(listOf(ByteArray(20))) }
        val anchors = mutableListOf(authority.certificate)
        val trust = TlsTrust.Anchors(anchors)
        anchors.clear()
        assertEquals(listOf(authority.certificate), trust.certificates, "the list is copied")
        assertEquals("Anchors(1 certificates)", trust.toString())
        assertEquals("TlsClientConfig(trust=Platform, pinner=none, allowsAnyPortWithoutAlpn=false, identity=none, handshakeTimeout=10s)", TlsClientConfig.Default.toString())
        assertEquals(
            "TlsClientConfig(trust=Anchors(1 certificates), pinner=set, allowsAnyPortWithoutAlpn=true, identity=set, handshakeTimeout=1s)",
            TlsClientConfig(trust, { _, _ -> true }, allowsAnyPortWithoutAlpn = true, authority.identity(), 1.seconds).toString(),
        )
        assertNull(TlsClientConfig().pinner)
        assertFailsWith<IllegalArgumentException> { TlsClientConfig(handshakeTimeout = 0.seconds) }
    }

    /**
     * RFC 9325 §4.2: the ClientHello offers forward secrecy and AEAD only, and no more than the versions of §3.1.1. The
     * one value more is the signal of RFC 5746 §3.3, that this client knows secure renegotiation (§3.5).
     */
    @Test
    fun rfc9325Section4_2OnlySuitesWithForwardSecrecyAndAeadAreOffered() = real {
        val hello = helloTo("127.0.0.1")
        val tls13 = if ("TLSv1.3" in TlsHere.versions) listOf(0x1301, 0x1302, 0x1303) else emptyList()
        val ecdheWithAesGcm = listOf(0xC02B, 0xC02F, 0xC02C, 0xC030)
        assertEquals(tls13 + ecdheWithAesGcm, hello.cipherSuites - EMPTY_RENEGOTIATION_INFO_SCSV)
        assertTrue(EMPTY_RENEGOTIATION_INFO_SCSV in hello.cipherSuites || RENEGOTIATION_INFO in hello.extensions, "${hello.cipherSuites}")
        assertTrue(EXTENDED_MASTER_SECRET in hello.extensions, "RFC 7627, RFC 9325 §3.5: ${hello.extensions}")
        assertEquals(TlsHere.hasAlpn, ALPN in hello.extensions, "RFC 8323 §8.2: ${hello.extensions}")
        assertFalse(SERVER_NAME in hello.extensions, "RFC 6066 §3: no address as server name, ${hello.extensions}")
        // Not left to the platform, which may still have older ones and only happens to disable them.
        val context = tlsContext(authority.identity(), trust = null)
        for (engine in listOf(context.clientEngine("127.0.0.1", Alpn.Platform), context.serverEngine(TlsClientCertificates.NotRequested, Alpn.Platform))) {
            assertEquals(TlsHere.versions.reversed(), engine.enabledProtocols.toList())
        }
    }

    /**
     * RFC 6066 §3: a name goes out as SNI, and an address does not. Nor does a name that JSSE refuses, which is no failure.
     * Android leaves out a name without a dot too, from API level 29 on all but localhost.
     */
    @Test
    fun rfc6066Section3NamesAndNoAddressesAreServerNames() = real {
        for (name in listOf("b\u00fccher.example", "device.example.")) {
            assertTrue(SERVER_NAME in helloTo(name).extensions, name)
        }
        for (host in listOf("::1", "fe80::1%1", "192.0.2.1", "gate_way.local")) assertFalse(SERVER_NAME in helloTo(host).extensions, host)
        assertEquals(!TlsHere.isAndroid, SERVER_NAME in helloTo("gateway").extensions)
        val sendsLocalhost = TlsHere.androidLevel == null || TlsHere.androidLevel >= 29
        assertEquals(sendsLocalhost, SERVER_NAME in helloTo("localhost").extensions)
    }

    /** The ClientHello of a connection to [host], which goes to this test instead. */
    private suspend fun helloTo(host: String): ClientHelloRecorder.ClientHello = ClientHelloRecorder().use { recorder ->
        val engine = tlsContext(identity = null, trust = null).clientEngine(host, Alpn.Platform)
        val raw = assertIs<ByteStreamConnection>(KtorTcpConnector().connect(Endpoint.Tcp("127.0.0.1", recorder.port)))
        val error = assertFailsWith<SSLHandshakeException> { TlsStream(raw, engine).handshake(10.seconds) }
        assertEquals("The peer ended the connection during the TLS handshake", error.message)
        raw.close()
        assertNotNull(recorder.hello)
    }

    private companion object {
        const val SERVER_NAME = 0
        const val ALPN = 16
        const val EXTENDED_MASTER_SECRET = 23
        const val RENEGOTIATION_INFO = 0xFF01
        const val EMPTY_RENEGOTIATION_INFO_SCSV = 0x00FF
    }
}
