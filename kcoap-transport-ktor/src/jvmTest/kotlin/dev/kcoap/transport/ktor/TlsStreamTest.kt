package dev.kcoap.transport.ktor

import dev.kcoap.transport.PeerIdentity
import java.io.IOException
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.yield

/**
 * TLS between two engines over a pipe in memory, where every byte can be looked at, cut and delayed: every pair of the
 * JDK's TLS and Android's, which the same code meets there.
 */
abstract class TlsStreamChecks internal constructor(private val clientTls: PlatformTls, private val serverTls: PlatformTls) {
    private class Side(val pipe: MemoryPipe, val engine: SSLEngine) {
        val stream = TlsStream(pipe, engine)

        suspend fun readExactly(count: Int) = TlsConnection(stream, pipe.remote, PeerIdentity.None).readExactly(count)
        suspend fun readOne() = stream.read(ByteArray(1), 0, 1)
    }

    private val authority = TestCertificates.authority("kcoap test CA")
    private val identity = TestCertificates.issue(authority, "server", dnsNames = listOf("device.example")).identity()
    private val versions = TlsHere.versions

    private val trust = TlsTrust.Anchors(listOf(authority.certificate))

    private fun clientContext(identity: TlsIdentity? = null, pinner: CertificatePinner? = null) =
        clientTls.asPlatform { tlsContext(identity, ServerCertificateCheck(trust.trustManager(), "device.example", pinner)) }

    private fun serverContext(certificates: TlsClientCertificates = TlsClientCertificates.NotRequested) =
        serverTls.asPlatform { tlsContext(identity, certificates.trustOrNull?.trustManager()) }

    private fun sides(
        version: String,
        client: SSLEngine = clientContext().clientEngine("device.example", Alpn.Platform),
        server: SSLEngine = serverContext().serverEngine(TlsClientCertificates.NotRequested, Alpn.Platform),
    ): Pair<Side, Side> {
        val up = Channel<ByteArray>(Channel.UNLIMITED)
        val down = Channel<ByteArray>(Channel.UNLIMITED)
        client.enabledProtocols = arrayOf(version)
        return Side(MemoryPipe(down, up), client) to Side(MemoryPipe(up, down), server)
    }

    /** How the handshake ended on each side, after which each side has closed, as the connector and the listener do. */
    private suspend fun outcomes(client: Side, server: Side): Pair<Throwable?, Throwable?> = coroutineScope {
        suspend fun outcomeOf(side: Side) = runCatching { side.stream.handshake(5.seconds) }.exceptionOrNull().also { if (it != null) side.stream.close() }
        val ofClient = async { outcomeOf(client) }
        outcomeOf(server).let { ofClient.await() to it }
    }

    private fun tlsOf(side: Side, client: Side) = if (side === client) clientTls else serverTls

    private fun Throwable?.mentions(text: String) = text in this?.message.orEmpty().lowercase()

    /** Whether it is the alert of a server that wants another certificate, or one. Android 10 does not call it an alert. */
    private fun Throwable.saysWhyItWasRefused() = mentions("alert") || isAlert("certificate_required")

    private suspend fun shakeHands(client: Side, server: Side) = coroutineScope {
        launch { client.stream.handshake(5.seconds) }
        launch { server.stream.handshake(5.seconds) }
    }

    /** Runs [block] with both sides of an established connection, once for each version. */
    private fun connected(block: suspend (version: String, client: Side, server: Side) -> Unit) = real {
        for (version in versions) {
            val (client, server) = sides(version)
            shakeHands(client, server)
            assertEquals(version, client.engine.session.protocol)
            block(version, client, server)
        }
    }

    @Test
    fun recordsArePutTogetherFromSingleBytes() = real {
        for (version in versions) {
            val (client, server) = sides(version)
            client.pipe.pieces = 1
            server.pipe.pieces = 1
            shakeHands(client, server)
            // Two records: an emulator needs a while for so many reads.
            val message = ByteArray(17_000) { (it * 7).toByte() }
            client.stream.write(message)
            assertContentEquals(message, server.readExactly(message.size))
            server.stream.write(message)
            assertContentEquals(message, client.readExactly(message.size))
        }
    }

    /** A message goes to the transport in one piece, so a writer that is cancelled cannot leave half of one behind. */
    @Test
    fun aMessageOfManyRecordsIsOneWrite() = connected { _, client, server ->
        val before = client.pipe.written.size
        val message = ByteArray(1 shl 20) { (it * 31).toByte() }
        client.stream.write(message)
        assertEquals(before + 1, client.pipe.written.size)
        assertContentEquals(message, server.readExactly(message.size))
        client.stream.write(ByteArray(0))
        assertEquals(before + 1, client.pipe.written.size, "nothing to say")
        assertEquals(0, server.stream.read(ByteArray(1), 0, 0))
    }

    /** RFC 8446 §6.1: close_notify is the end, and stays it. */
    @Test
    fun rfc8446Section6_1CloseNotifyIsTheEndOfTheStream() = connected { _, client, server ->
        client.stream.write(byteArrayOf(1, 2))
        client.stream.close()
        assertContentEquals(byteArrayOf(1, 2), server.readExactly(2))
        repeat(2) { assertEnds { server.readOne() } }
        // The other direction is still open in TLS 1.3, and one more message must not make the engine talk for ever.
        runCatching { server.stream.write(byteArrayOf(3)) }
        server.stream.close()
        server.stream.close()
        assertEquals(-1, client.readOne(), "closed by this side")
        assertFailsWith<IOException> { client.stream.write(byteArrayOf(1)) }
    }

    /** RFC 8446 §6.1: a stream that ends without close_notify may have been cut, and says so each time. */
    @Test
    fun rfc8446Section6_1AStreamThatIsCutOffFails() = connected { _, client, server ->
        client.stream.write(byteArrayOf(1, 2))
        client.pipe.close()
        assertContentEquals(byteArrayOf(1, 2), server.readExactly(2))
        val before = server.pipe.written.size
        repeat(2) {
            val error = assertFailsWith<SSLException> { server.readOne() }
            assertTrue("without TLS close_notify" in error.message.orEmpty(), error.message)
        }
        assertEquals(before, server.pipe.written.size, "the engine has not failed, so it has no alert")
        server.stream.close()
        assertEquals(-1, server.readOne(), "closed by this side")
    }

    /** RFC 8446 §5.2, RFC 5246 §7.2.2: a record that was changed ends the connection, and the peer learns why. */
    @Test
    fun rfc8446Section5_2AChangedRecordFailsAndThePeerGetsAnAlert() = connected { version, client, server ->
        client.pipe.tamper = { it.copyOf().apply { this[lastIndex] = (this[lastIndex] + 1).toByte() } }
        client.stream.write(byteArrayOf(1, 2))
        repeat(2) { assertFailsWith<SSLException>(version) { server.readOne() } }
        val error = assertFailsWith<SSLException> { client.readOne() }
        assertTrue(error.mentions("bad_record_mac"), "$version: ${error.message}")
    }

    @Test
    fun bytesThatAreNoTlsFailTheHandshake() = real {
        val (client, server) = sides(versions.last())
        client.pipe.write("GET / HTTP/1.1\r\n\r\n".encodeToByteArray())
        assertFailsWith<SSLException> { server.stream.handshake(5.seconds) }
        // The alert went out, and the client had its time to close before the server did. Android's engine has none for this.
        assertEquals(if (serverTls.isConscrypt) 0 else 1, server.pipe.written.size)
        val (silent, waiting) = sides(versions.last())
        silent.pipe.close()
        val error = assertFailsWith<SSLHandshakeException> { waiting.stream.handshake(5.seconds) }
        assertEquals("The peer ended the connection during the TLS handshake", error.message)
    }

    /** A record may say it has up to 65535 bytes. */
    @Test
    fun aRecordThatIsTooLongIsRefusedBeforeItIsRead() = connected { version, client, server ->
        client.pipe.write(byteArrayOf(23, 3, 3, -1, -1) + ByteArray(70_000))
        assertFailsWith<SSLException>(version) { server.readOne() }
    }

    @Test
    fun aHandshakeThatStallsRunsOutOfTime() = real {
        val (_, server) = sides(versions.last())
        val error = assertFailsWith<SSLException> { server.stream.handshake(200.milliseconds) }
        assertEquals("The TLS handshake took more than 200ms", error.message)
    }

    /**
     * RFC 8446 §4.6.3: a peer may ask for new keys at any time, and gets its answer. In TLS 1.2 the same call of the
     * engine is a renegotiation, which ends the connection (RFC 9325 §3.5).
     */
    @Test
    fun rfc8446Section4_6_3NewKeysAreAnsweredAndARenegotiationIsRefused() = connected { version, client, server ->
        for ((asking, asked) in listOf(client to server, server to client)) {
            // Android's engine cannot ask. When it is asked, it answers with what it sends next, as the RFC has it too.
            if (tlsOf(asking, client).isConscrypt) continue
            asking.engine.beginHandshake()
            if (version == "TLSv1.3") {
                asking.stream.write(byteArrayOf(5))
                val before = asked.pipe.written.size
                assertContentEquals(byteArrayOf(5), asked.readExactly(1))
                if (!tlsOf(asked, client).isConscrypt) assertEquals(before + 1, asked.pipe.written.size, "answered at once")
                asked.stream.write(byteArrayOf(6))
                assertContentEquals(byteArrayOf(6), asking.readExactly(1))
            } else {
                // The engine of the asking side is in a handshake now, so its stream cannot send the request.
                val hello = ByteArray(20_000)
                val result = asking.engine.wrap(java.nio.ByteBuffer.allocate(0), java.nio.ByteBuffer.wrap(hello))
                asking.pipe.write(hello.copyOf(result.bytesProduced()))
                val error = assertFailsWith<SSLException> { asked.readOne() }
                assertTrue(error.mentions("renegotiation"), error.message)
                break
            }
        }
    }

    /** What waits for a peer that does not read must not keep the close waiting. */
    @Test
    fun aCloseDoesNotWaitForAWriterThatIsStuck() = connected { _, client, _ ->
        client.pipe.isStuck = true
        coroutineScope {
            // As far as the pipe, where it is stuck.
            val writing = launch(start = CoroutineStart.UNDISPATCHED) { client.stream.write(byteArrayOf(1)) }
            assertTrue(writing.isActive)
            client.stream.close()
            writing.cancel()
        }
    }

    /** A key manager without a key for the client's algorithms, and one that breaks. */
    @Test
    fun aServerThatCannotSignRefusesTheHandshake() = real {
        val up = Channel<ByteArray>(Channel.UNLIMITED)
        val server = serverTls.asPlatform { tlsContext(null, null) }.serverEngine(TlsClientCertificates.NotRequested, Alpn.Platform)
        val (client, _) = sides(versions.last())
        coroutineScope {
            launch { assertFailsWith<SSLException> { client.stream.handshake(300.milliseconds) } }
            up.send(client.awaitHello())
            assertFailsWith<SSLHandshakeException> { TlsStream(MemoryPipe(up, Channel(Channel.UNLIMITED)), server).handshake(5.seconds) }
        }
    }

    /** RFC 8446 §4.4.2: the certificate of a client arrives, and one that has none is refused, and told so. */
    @Test
    fun rfc8446Section4_4_2AClientShowsItsCertificateOrIsRefused() = real {
        val device = TestCertificates.issue(authority, "device 7", isClient = true)
        val required = TlsClientCertificates.Required(trust)
        for (version in versions) {
            val (client, server) = sides(
                version,
                clientContext(device.identity()).clientEngine("device.example", Alpn.Platform),
                serverContext(required).serverEngine(required, Alpn.Platform),
            )
            shakeHands(client, server)
            assertEquals(device.certificate, server.engine.session.peerCertificates.first(), version)
            client.stream.write(byteArrayOf(1))
            assertContentEquals(byteArrayOf(1), server.readExactly(1))

            val (stranger, strict) = sides(version, server = serverContext(required).serverEngine(required, Alpn.Platform))
            val (ofClient, ofServer) = outcomes(stranger, strict)
            assertIs<SSLException>(ofServer, version)
            // In TLS 1.3 the client is done before the server has looked at what it sent.
            val alert = ofClient ?: assertFailsWith<SSLException>(version) { stranger.readOne() }
            assertTrue(alert.saysWhyItWasRefused(), "$version: ${alert.message}")
        }
    }

    /**
     * RFC 8446 §4.4.2: a client of TLS 1.3 that is refused learns it after its handshake, when it writes already. The
     * write fails too, and says why, whether the alert was read before or is still waiting.
     */
    @Test
    fun rfc8446Section4_4_2AWriteThatFailsSaysWhyThePeerRefusedTheClient() = real {
        assumeTls13()
        val required = TlsClientCertificates.Required(trust)
        for (isRead in listOf(true, false)) {
            val refusing = serverContext(required).serverEngine(required, Alpn.Platform)
            val (stranger, strict) = sides("TLSv1.3", server = refusing)
            val (ofClient, ofServer) = outcomes(stranger, strict)
            assertEquals(null, ofClient)
            assertIs<SSLException>(ofServer)
            if (isRead) assertFailsWith<SSLException> { stranger.readOne() }
            // As a socket whose peer has gone: the first write after that fails.
            stranger.pipe.close()
            repeat(2) {
                val error = assertFailsWith<IOException> { stranger.stream.write(byteArrayOf(1)) }
                assertTrue(error.saysWhyItWasRefused(), "read before: $isRead, ${error.message}")
            }
            assertTrue(assertFailsWith<SSLException> { stranger.readOne() }.saysWhyItWasRefused())
        }
    }

    /** Nor does a write that fails lose what the peer had sent before it went. */
    @Test
    fun aWriteThatFailsLeavesWhatHasArrivedToTheReader() = connected { _, client, server ->
        server.stream.write(byteArrayOf(1, 2))
        client.pipe.close()
        assertFailsWith<IOException> { client.stream.write(byteArrayOf(3)) }
        assertContentEquals(byteArrayOf(1, 2), client.readExactly(2))
    }

    /** RFC 8446 §6.2: a client that does not take the server's certificate says so, which an operator then sees. */
    @Test
    fun rfc8446Section6_2AServerLearnsThatItsCertificateWasRefused() = real {
        for (version in versions) {
            val (client, server) = sides(version, clientContext(pinner = { _, _ -> false }).clientEngine("device.example", Alpn.Platform))
            val (ofClient, ofServer) = outcomes(client, server)
            assertIs<SSLHandshakeException>(ofClient, version)
            assertTrue(ofServer.mentions("certificate_unknown"), "$version: $ofServer")
        }
    }

    /**
     * RFC 5246 §7.3: in the handshake of a resumed session the client's Finished comes last, not the server's. Only a
     * client that names its server resumes one, which kcoap's own does not.
     */
    @Test
    fun rfc5246Section7_3ASessionIsResumed() = real {
        // As a server Android's TLS resumes no session of TLS 1.3 here, which costs a handshake and nothing else.
        for (version in if (serverTls.isConscrypt) versions.take(1) else versions) {
            var checks = 0
            val clients = clientContext(pinner = { _, _ -> true.also { checks++ } })
            val servers = serverContext()
            repeat(2) {
                val named = clients.createSSLEngine("device.example", 5684).apply {
                    useClientMode = true
                    sslParameters = clients.clientEngine("device.example", Alpn.Platform).sslParameters
                }
                val (client, server) = sides(version, named, servers.serverEngine(TlsClientCertificates.NotRequested, Alpn.Platform))
                shakeHands(client, server)
                // To the end, since the ticket of TLS 1.3 comes after the handshake.
                server.stream.write(byteArrayOf(1))
                assertContentEquals(byteArrayOf(1), client.readExactly(1))
                client.stream.close()
                assertEnds(version) { server.readOne() }
                server.stream.close()
            }
            // Android 8.1 and 9 resume none between two engines, which costs a handshake too.
            assertEquals(if (TlsHere.androidLevel in 27..28) 2 else 1, checks, "$version, resumed")
        }
    }

    private suspend fun Side.awaitHello(): ByteArray {
        while (pipe.written.isEmpty()) yield()
        return pipe.written.first()
    }
}

class TlsStreamTest : TlsStreamChecks(PlatformTls.JDK, PlatformTls.JDK)

class AndroidClientTlsStreamTest : TlsStreamChecks(PlatformTls.ANDROID, PlatformTls.JDK)

class AndroidServerTlsStreamTest : TlsStreamChecks(PlatformTls.JDK, PlatformTls.ANDROID)

class AndroidTlsStreamTest : TlsStreamChecks(PlatformTls.ANDROID, PlatformTls.ANDROID)
