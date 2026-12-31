package dev.kcoap.transport.ktor

import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.network.tls.tls
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.writeFully
import java.io.IOException
import java.net.BindException
import java.net.Socket
import java.security.Principal
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLException
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedKeyManager
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

/** KtorTlsListener over real sockets, with kcoap's own connector and with the JDK's TLS sockets as clients. */
class KtorTlsListenerTest {
    private val authority = TestCertificates.authority("kcoap test CA")
    private val server = TestCertificates.issue(authority, "server", dnsNames = listOf("localhost"), ipAddresses = listOf("127.0.0.1"))
    private val trust = TlsTrust.Anchors(listOf(authority.certificate))
    private val config = serverConfig(server.identity())
    private val versions = TlsHere.versions

    private val taken = CopyOnWriteArrayList<ByteStreamConnection>()

    @AfterTest
    fun closeWhatWasTaken() = real { taken.forEach { it.close() } }

    private fun listening(config: TlsServerConfig = this.config, block: suspend (KtorTlsListener) -> Unit) = real {
        val listener = KtorTlsListener.bind(config, "127.0.0.1")
        try {
            block(listener)
        } finally {
            listener.close()
        }
    }

    /**
     * The next connection, closed after the test if not by it. One that stays open keeps its selector, and on Android
     * that never rests once the peer has gone: poll(2) reports a hang-up whether or not anybody asked.
     */
    private suspend fun KtorTlsListener.next() = assertIs<ByteStreamConnection>(accept()).also { taken += it }

    /** A client on the JDK's TLS sockets, whose handshake is still to be made. */
    private fun jdkClient(
        listener: KtorTlsListener,
        version: String = TlsHere.versions.last(),
        certificate: TestCertificates.Issued? = null,
        protocols: List<String> = listOf("coap"),
        context: SSLContext = contextOf(certificate),
        tcp: Socket = Socket("127.0.0.1", listener.localEndpoint.port),
    ): SSLSocket = (context.socketFactory.createSocket(tcp, "localhost", listener.localEndpoint.port, true) as SSLSocket).apply {
        soTimeout = 10_000
        enabledProtocols = arrayOf(version)
        if (TlsHere.hasAlpn) sslParameters = sslParameters.apply { applicationProtocols = protocols.toTypedArray() }
    }

    private fun contextOf(certificate: TestCertificates.Issued?, vararg more: X509Certificate) =
        tlsContext(certificate?.let { TlsIdentity(ShowsAlways(it, more)) }, trust.trustManager())

    /** Shows [issued] with [more] to any server, where the platform's key managers show only what the server would take. */
    private class ShowsAlways(private val issued: TestCertificates.Issued, private val more: Array<out X509Certificate>) : X509ExtendedKeyManager() {
        /** How often a server asked for it. */
        var timesShown = 0
            private set

        override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?) = arrayOf("key")
        override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?) = "key".also { timesShown++ }
        override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?) = null
        override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?) = null
        override fun getCertificateChain(alias: String?) = arrayOf(issued.certificate, *more)
        override fun getPrivateKey(alias: String?) = issued.keys.private
    }

    @Test
    fun bytesTravelBothWaysAndThePeersAreReachedOverTls() = listening { listener ->
        assertEquals(CoapScheme.COAPS_TCP, listener.scheme)
        assertTrue(listener.localEndpoint.usesTls)
        val connector = KtorTlsConnector(clientConfig(trust))
        val message = ByteArray(1 shl 20) { (it * 31).toByte() }
        coroutineScope {
            val client = async { assertIs<ByteStreamConnection>(connector.connect(Endpoint.Tcp("127.0.0.1", listener.localEndpoint.port, usesTls = true))) }
            val accepted = listener.next()
            assertEquals("127.0.0.1", assertIs<Endpoint.Tcp>(accepted.remote).host)
            assertTrue((accepted.remote as Endpoint.Tcp).usesTls)
            assertEquals(PeerIdentity.None, accepted.peerIdentity)
            assertTrue(accepted.toString().startsWith("KtorTlsConnection("))
            launch { client.await().write(message) }
            assertContentEquals(message, accepted.readExactly(message.size))
            launch { accepted.write(message) }
            assertContentEquals(message, client.await().readExactly(message.size))
            client.await().close()
            assertEnds(accepted)
            accepted.close()
        }
        connector.close()
        listener.close()
        listener.close()
        assertNull(listener.accept())
    }

    /** RFC 8323 §9.1: a client's certificate is its identity, by the path to the authority that vouched for it. */
    @Test
    fun aClientCertificateIsTheIdentityOfThePeer() = listening(serverConfig(server.identity(), TlsClientCertificates.Required(trust))) { listener ->
        val intermediate = TestCertificates.issue(authority, "devices", isAuthority = true)
        val device = TestCertificates.issue(intermediate, "device 7", isClient = true)
        // A client may add what it likes to its chain, here the certificate of somebody with more rights.
        val stranger = TestCertificates.issue(authority, "operators", isAuthority = true)
        for (version in versions) {
            val context = contextOf(device, intermediate.certificate, stranger.certificate)
            jdkClient(listener, version, context = context).use { client ->
                client.startHandshake()
                if (TlsHere.hasAlpn) assertEquals("coap", client.applicationProtocol)
                val expected = listOf(device.certificate, intermediate.certificate, authority.certificate)
                assertEquals(PeerIdentity.Certificate(expected.map { it.encoded }), listener.next().peerIdentity, version)
            }
        }
    }

    /**
     * A client with a valid certificate cannot put itself under an authority of its choice, by a certificate it made for
     * the name and the key of the real one: an access policy that asks who issued a certificate would believe it.
     */
    @Test
    fun aClientCannotInventTheAuthorityOverItself() = listening(serverConfig(server.identity(), TlsClientCertificates.Required(trust))) { listener ->
        val users = TestCertificates.issue(authority, "users", isAuthority = true)
        val mallory = TestCertificates.issue(users, "mallory", isClient = true)
        val operators = TestCertificates.authority("operators")
        val forged = TestCertificates.crossSigned(users, operators)
        for (version in versions) {
            val context = contextOf(mallory, forged, operators.certificate, users.certificate)
            jdkClient(listener, version, context = context).use { client ->
                client.startHandshake()
                val expected = listOf(mallory.certificate, users.certificate, authority.certificate)
                assertEquals(PeerIdentity.Certificate(expected.map { it.encoded }), listener.next().peerIdentity, version)
            }
        }
    }

    /** A session that is resumed (RFC 5077, RFC 8446 §2.2) does not show the certificate again, and still has it. */
    @Test
    fun aResumedSessionKeepsTheIdentityOfThePeer() = listening(serverConfig(server.identity(), TlsClientCertificates.Required(trust))) { listener ->
        for (version in versions) {
            val keys = ShowsAlways(TestCertificates.issue(authority, "device 7", isClient = true), emptyArray())
            val context = tlsContext(TlsIdentity(keys), trust.trustManager())
            val identities = List(2) {
                jdkClient(listener, version, context = context).use { client ->
                    client.startHandshake()
                    val accepted = listener.next()
                    accepted.close()
                    // To the end, since the ticket of TLS 1.3 comes after the handshake.
                    client.inputStream.read()
                    accepted.peerIdentity
                }
            }
            // Conscrypt does not resume in TLS 1.3 here, and then the certificate is shown again.
            if (!TlsHere.isAndroid || version == "TLSv1.2") assertEquals(1, keys.timesShown, "$version, resumed")
            assertIs<PeerIdentity.Certificate>(identities[0])
            assertEquals(identities[0], identities[1], version)
        }
    }

    /** RFC 8446 §4.4.2.4: who has no certificate, or one of another authority or of a server, is refused with an alert. */
    @Test
    fun aClientWithoutAValidCertificateIsRefused() = listening(serverConfig(server.identity(), TlsClientCertificates.Required(trust))) { listener ->
        val stranger = TestCertificates.issue(TestCertificates.authority("another CA"), "device 7", isClient = true)
        val expired = TestCertificates.issue(authority, "device 7", isClient = true, validDays = 0)
        for (version in versions) for (certificate in listOf(null, stranger, expired, server)) {
            jdkClient(listener, version, certificate).use { client ->
                val error = assertFailsWith<SSLException>("$version $certificate") {
                    client.startHandshake()
                    client.inputStream.read()
                }
                assertTrue(error.isAlert(""), "$version $certificate: ${error.message}")
            }
        }
        jdkClient(listener, certificate = TestCertificates.issue(authority, "device 8", isClient = true)).use { client ->
            client.startHandshake()
            assertIs<PeerIdentity.Certificate>(listener.next().peerIdentity)
        }
    }

    @Test
    fun anOptionalCertificateMayBeMissingButNotWrong() = listening(serverConfig(server.identity(), TlsClientCertificates.Optional(trust))) { listener ->
        for (version in versions) {
            jdkClient(listener, version).use { client ->
                client.startHandshake()
                assertEquals(PeerIdentity.None, listener.next().peerIdentity)
            }
            jdkClient(listener, version, TestCertificates.issue(authority, "device", isClient = true)).use { client ->
                client.startHandshake()
                assertIs<PeerIdentity.Certificate>(listener.next().peerIdentity)
            }
            jdkClient(listener, version, TestCertificates.selfSigned("device")).use { client ->
                assertFailsWith<SSLException> {
                    client.startHandshake()
                    client.inputStream.read()
                }
            }
        }
    }

    /** RFC 8323 §8.2: a client offers `coap` on every port but 5684; RFC 7301 §3.2: other protocols only get an alert. */
    @Test
    fun rfc8323Section8_2AClientThatDoesNotOfferCoapIsRefused() = listening { listener ->
        assumeAlpn()
        for (version in versions) {
            jdkClient(listener, version, protocols = listOf("h2")).use { client ->
                if (TlsHere.isAndroid) {
                    // Conscrypt goes on without a protocol, as if the client had offered none.
                    client.startHandshake()
                    assertEquals(-1, client.inputStream.read(), "closed, with close_notify")
                } else {
                    val error = assertFailsWith<SSLException> { client.startHandshake() }
                    assertTrue(error.isAlert("no_application_protocol"), "$version: ${error.message}")
                }
            }
            jdkClient(listener, version, protocols = emptyList()).use { client ->
                client.startHandshake()
                assertEquals(-1, client.inputStream.read(), "closed, with close_notify")
            }
        }
        jdkClient(listener, protocols = listOf("h2", "coap")).use { client ->
            client.startHandshake()
            assertEquals("coap", client.applicationProtocol)
            listener.next()
        }
    }

    @Test
    fun aClientWithoutAlpnIsServedWhereThatIsAllowed() = listening(TlsServerConfig(server.identity(), allowsAnyPortWithoutAlpn = true)) { listener ->
        jdkClient(listener, protocols = emptyList()).use { client ->
            client.startHandshake()
            listener.next().write(byteArrayOf(1))
            assertEquals(1, client.inputStream.read())
        }
    }

    /** As on Android before API level 29. */
    @Test
    fun aPlatformWithoutAlpnServesOtherPortsOnlyWhenAllowed() = real {
        val none = Alpn(null, null)
        val log = dev.kcoap.log.LoggerFactory.Global
        val config = TlsServerConfig(server.identity())
        val error = assertFailsWith<IllegalArgumentException> { KtorTlsListener.bind(config, "127.0.0.1", 0, null, log, none) }
        assertTrue("needs ALPN `coap`" in error.message.orEmpty(), error.message)
        val lenient = TlsServerConfig(server.identity(), allowsAnyPortWithoutAlpn = true)
        val listener = KtorTlsListener.bind(lenient, "127.0.0.1", 0, null, log, none)
        jdkClient(listener).use { client ->
            client.startHandshake()
            if (TlsHere.hasAlpn) assertEquals("", client.applicationProtocol.orEmpty())
            listener.next()
        }
        listener.close()
        // Port 5684 needs none, by RFC 8323 §8.2.
        val onDefaultPort = try {
            KtorTlsListener.bind(config, "127.0.0.1", 5684, null, log, none)
        } catch (e: IOException) {
            assertIs<BindException>(e.cause)
            return@real
        }
        jdkClient(onDefaultPort, protocols = emptyList()).use { client ->
            client.startHandshake()
            onDefaultPort.next()
        }
        onDefaultPort.close()
    }

    /** kcoap 0.1.0 had ktor's TLS, whose client has TLS 1.2 only and no ALPN. */
    @Test
    fun aClientOnKtorsTlsIsServedWhereThatIsAllowed() = listening(TlsServerConfig(server.identity(), allowsAnyPortWithoutAlpn = true)) { listener ->
        val selector = SelectorManager(Dispatchers.IO)
        val message = ByteArray(100_000) { (it * 31).toByte() }
        val client = aSocket(selector).tcp().connect("127.0.0.1", listener.localEndpoint.port).tls(Dispatchers.IO) {
            serverName = "localhost"
            trustManager = this@KtorTlsListenerTest.trust.trustManager()
        }
        val output = client.openWriteChannel(autoFlush = true)
        val input = client.openReadChannel()
        val accepted = listener.next()
        coroutineScope {
            launch { output.writeFully(message) }
            assertContentEquals(message, accepted.readExactly(message.size))
            launch { accepted.write(message) }
            assertContentEquals(message, input.readByteArray(message.size))
        }
        output.flushAndClose()
        assertEquals(-1, accepted.read(ByteArray(1), 0, 1), "it sends close_notify")
        accepted.close()
        selector.close()
    }

    /** Clients that say nothing, or that speak something else, keep nobody else waiting. */
    @Test
    fun handshakesThatStallDoNotHoldUpOthers() = listening { listener ->
        val silent = List(20) { Socket("127.0.0.1", listener.localEndpoint.port) }
        repeat(5) {
            Socket("127.0.0.1", listener.localEndpoint.port).use { it.getOutputStream().write("GET / HTTP/1.1\r\n\r\n".toByteArray()) }
        }
        val start = TimeSource.Monotonic.markNow()
        jdkClient(listener).use { client ->
            client.startHandshake()
            listener.next()
        }
        assertTrue(start.elapsedNow() < 5.seconds, "${start.elapsedNow()}")
        silent.forEach { it.close() }
    }

    /**
     * Clients that waited to be accepted have sent their first message already. The work for one of them, here a key that
     * takes its time, must not keep the next from being accepted.
     */
    @Test
    fun aSlowKeyDoesNotHoldUpClientsThatHaveWaited() {
        val clients = 8
        val together = CountDownLatch(clients)
        val slow = object : X509ExtendedKeyManager() {
            private val keys = server.identity().keyManager
            private val seen = ConcurrentHashMap.newKeySet<SSLEngine>()

            override fun chooseEngineServerAlias(keyType: String?, issuers: Array<out Principal>?, engine: SSLEngine): String? {
                if (seen.add(engine)) {
                    together.countDown()
                    together.await(5, TimeUnit.SECONDS)
                }
                return keys.chooseEngineServerAlias(keyType, issuers, engine)
            }

            override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?) = null
            override fun chooseClientAlias(keyType: Array<out String>?, issuers: Array<out Principal>?, socket: Socket?) = null
            override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?) = keys.getServerAliases(keyType, issuers)
            override fun chooseServerAlias(keyType: String?, issuers: Array<out Principal>?, socket: Socket?) = null
            override fun getCertificateChain(alias: String?) = keys.getCertificateChain(alias)
            override fun getPrivateKey(alias: String?) = keys.getPrivateKey(alias)
        }
        listening(serverConfig(TlsIdentity(slow), maxPendingHandshakes = clients, handshakeTimeout = 1.seconds)) { listener ->
            // They take every place for a second, in which the others connect and send.
            val silent = List(clients) { Socket("127.0.0.1", listener.localEndpoint.port) }
            delay(200.milliseconds)
            val waiting = List(clients) { jdkClient(listener) }
            coroutineScope {
                waiting.forEach { client -> launch(Dispatchers.IO) { runCatching { client.startHandshake() } } }
                assertTrue(withContext(Dispatchers.IO) { together.await(4, TimeUnit.SECONDS) }, "${together.count} were not accepted")
            }
            (silent + waiting).forEach { it.close() }
        }
    }

    /** With every place taken by a client that stalls, the next one is served when their time is up. */
    @Test
    fun aHandshakeThatStallsLosesItsPlace() = listening(serverConfig(server.identity(), maxPendingHandshakes = 2, handshakeTimeout = 500.milliseconds)) { listener ->
        val silent = List(2) { Socket("127.0.0.1", listener.localEndpoint.port).apply { soTimeout = 10_000 } }
        delay(100.milliseconds)
        val start = TimeSource.Monotonic.markNow()
        jdkClient(listener).use { client ->
            client.startHandshake()
            assertTrue(start.elapsedNow() > 200.milliseconds, "it had to wait: ${start.elapsedNow()}")
            listener.next()
        }
        // The server has closed them, after an alert or without.
        silent.forEach { it.getInputStream().readBytes() }
    }

    @Test
    fun fiftyConnectionsAtOnce() = listening { listener ->
        val connector = KtorTlsConnector(clientConfig(trust))
        val peer = Endpoint.Tcp("localhost", listener.localEndpoint.port, usesTls = true)
        coroutineScope {
            launch {
                repeat(50) {
                    val connection = listener.next()
                    launch {
                        connection.write(connection.readExactly(30_000))
                        assertEnds(connection)
                        connection.close()
                    }
                }
            }
            List(50) { index ->
                async {
                    val connection = assertIs<ByteStreamConnection>(connector.connect(peer))
                    val message = ByteArray(30_000) { (it + index).toByte() }
                    connection.write(message)
                    assertContentEquals(message, connection.readExactly(message.size))
                    connection.close()
                }
            }.awaitAll()
        }
        connector.close()
    }

    /** RFC 9325 §3.5: JSSE as a client may ask for a renegotiation in TLS 1.2; the server ends the connection. */
    @Test
    fun rfc9325Section3_5ARenegotiationEndsTheConnection() = listening { listener ->
        assumeJdk("a client on Conscrypt cannot ask for a renegotiation")
        jdkClient(listener, "TLSv1.2").use { client ->
            client.startHandshake()
            val connection = listener.next()
            coroutineScope {
                launch { runCatching { client.startHandshake() } }
                val error = assertFailsWith<SSLException> { connection.read(ByteArray(1), 0, 1) }
                assertTrue("renegotiation" in error.message.orEmpty(), error.message)
                connection.close()
            }
        }
    }

    /** RFC 8446 §6.1: who cuts the TCP connection cannot make the last message look like the last one. */
    @Test
    fun aConnectionThatIsCutOffFailsRatherThanEnds() = listening { listener ->
        for (version in versions) {
            val tcp = Socket("127.0.0.1", listener.localEndpoint.port)
            val client = jdkClient(listener, version, tcp = tcp)
            client.startHandshake()
            client.outputStream.write(byteArrayOf(1))
            val connection = listener.next()
            tcp.shutdownOutput()
            assertContentEquals(byteArrayOf(1), connection.readExactly(1))
            val error = assertFailsWith<SSLException> { connection.read(ByteArray(1), 0, 1) }
            assertTrue("without TLS close_notify" in error.message.orEmpty(), "$version: ${error.message}")
            connection.close()
            tcp.close()
        }
    }

    /** What was written before the close arrives, with close_notify after it, however slowly it is read. */
    @Test
    fun aSlowReaderGetsEverythingBeforeTheEnd() = listening { listener ->
        for (version in versions) jdkClient(listener, version).use { client ->
            client.startHandshake()
            val connection = listener.next()
            val message = ByteArray(3_000_000) { (it * 31).toByte() }
            coroutineScope {
                launch {
                    connection.write(message)
                    connection.close()
                }
                val received = ByteArray(message.size)
                for (start in received.indices step 300_000) {
                    delay(20.milliseconds)
                    client.inputStream.readUpTo(300_000).copyInto(received, start)
                }
                assertContentEquals(message, received)
                // The JDK reports a stream that was cut as an exception, not as the end.
                assertEquals(-1, client.inputStream.read(), version)
            }
        }
    }

    @Test
    fun aPeerThatNeverReadsDoesNotHoldTheClose() = listening { listener ->
        jdkClient(listener).use { client ->
            client.startHandshake()
            val connection = listener.next()
            coroutineScope {
                val writing = launch { runCatching { repeat(20) { connection.write(ByteArray(1_000_000)) } } }
                delay(300.milliseconds)
                assertTrue(writing.isActive, "the peer does not read")
                withTimeout(9.seconds) {
                    connection.close()
                    writing.join()
                }
            }
        }
    }

    /** `ConnectionListener.close` and `Connector.close`: connections already open stay open. */
    @Test
    fun connectionsOutliveTheListenerAndTheConnector() = listening { listener ->
        val connector = KtorTlsConnector(clientConfig(trust))
        coroutineScope {
            val opened = async { assertIs<ByteStreamConnection>(connector.connect(Endpoint.Tcp("localhost", listener.localEndpoint.port, usesTls = true))) }
            val accepted = listener.next()
            val client = opened.await()
            listener.close()
            connector.close()
            delay(200.milliseconds)
            val request = async { accepted.readExactly(1) }
            delay(100.milliseconds)
            client.write(byteArrayOf(1))
            assertContentEquals(byteArrayOf(1), request.await())
            accepted.write(byteArrayOf(2))
            assertContentEquals(byteArrayOf(2), client.readExactly(1))
            accepted.close()
            assertEnds(client)
            client.close()
        }
        eventually { assertFailsWith<Exception> { connector.connect(Endpoint.Tcp("localhost", listener.localEndpoint.port, usesTls = true)) } }
    }

    /** A connection nobody accepted, and a handshake that is not done, end with the listener. */
    @Test
    fun whatNobodyAcceptedEndsWithTheListener() = listening { listener ->
        val waiting = jdkClient(listener)
        waiting.startHandshake()
        val silent = Socket("127.0.0.1", listener.localEndpoint.port).apply { soTimeout = 10_000 }
        delay(200.milliseconds)
        listener.close()
        assertEquals(-1, waiting.inputStream.read())
        silent.getInputStream().readBytes()
        waiting.close()
        silent.close()
    }

    @Test
    fun aSocketThatFailsFailsTheAcceptAndABoundPortTheBind() = real {
        val selector = SelectorManager(Dispatchers.IO)
        val listener = KtorTlsListener.bind(config, "127.0.0.1", selector = selector)
        assertFailsWith<Exception> { KtorTlsListener.bind(config, "127.0.0.1", listener.localEndpoint.port) }
        assertFailsWith<IllegalArgumentException> { KtorTlsListener.bind(config, port = 70_000) }
        coroutineScope {
            val waiting = async { runCatching { listener.accept() } }
            delay(100.milliseconds)
            selector.close()
            assertIs<java.io.IOException>(waiting.await().exceptionOrNull())
        }
        assertTrue("${listener.localEndpoint.port}" in listener.toString())
        listener.close()
    }

    @Test
    fun theConfigurationChecksWhatItIsGivenAndShowsNoKeys() {
        assertFailsWith<IllegalArgumentException> { TlsServerConfig(server.identity(), maxPendingHandshakes = 0) }
        assertFailsWith<IllegalArgumentException> { TlsServerConfig(server.identity(), handshakeTimeout = 0.seconds) }
        val password = "test".toCharArray()
        val withoutKeys = server.keyStore(password).apply { deleteEntry("key") }
        assertFailsWith<IllegalArgumentException> { TlsIdentity(withoutKeys, password) }
        // Android's PKCS #12 has no passwords for keys, only the one of the file.
        if (!TlsHere.isAndroid) {
            assertFailsWith<java.security.UnrecoverableKeyException> { TlsIdentity(server.keyStore(password), "wrong".toCharArray()) }
        }
        assertEquals("TlsIdentity", server.identity().toString())
        assertNotNull(server.identity().keyManager.getPrivateKey(server.identity().keyManager.getServerAliases("EC", null).single()))
        assertEquals(
            "TlsServerConfig(clientCertificates=NotRequested, allowsAnyPortWithoutAlpn=${!TlsHere.hasAlpn}, maxPendingHandshakes=128, handshakeTimeout=10s)",
            config.toString(),
        )
        assertEquals("Required(trust=Platform)", TlsClientCertificates.Required(TlsTrust.Platform).toString())
        assertEquals("Optional(trust=Anchors(1 certificates))", TlsClientCertificates.Optional(trust).toString())
    }
}
