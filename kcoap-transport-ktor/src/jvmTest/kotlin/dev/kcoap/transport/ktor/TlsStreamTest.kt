package dev.kcoap.transport.ktor

import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import java.io.IOException
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.yield

/** TLS between two engines of the platform over a pipe in memory, where every byte can be looked at, cut and delayed. */
class TlsStreamTest {
    /** One side of a connection in memory. What it writes arrives in pieces of [pieces] bytes. */
    private class Pipe(private val inbound: Channel<ByteArray>, private val outbound: Channel<ByteArray>) : ByteStreamConnection {
        var pieces = Int.MAX_VALUE

        /** What changes the bytes on their way out, as an attacker on the path. */
        var tamper: (ByteArray) -> ByteArray = { it }

        /** Whether the other side has stopped reading: writing waits for ever. */
        var isStuck = false
        val written = mutableListOf<ByteArray>()
        private var rest = ByteArray(0)

        override val remote = Endpoint.Tcp("127.0.0.1", 1)
        override val peerIdentity = PeerIdentity.None

        override suspend fun read(into: ByteArray, offset: Int, length: Int): Int {
            if (rest.isEmpty()) rest = inbound.receiveCatching().getOrNull() ?: return -1
            val count = minOf(length, rest.size, pieces)
            rest.copyInto(into, offset, 0, count)
            rest = rest.copyOfRange(count, rest.size)
            return count
        }

        override suspend fun write(bytes: ByteArray) {
            written += bytes
            if (outbound.trySend(tamper(bytes)).isFailure) throw IOException("The pipe is closed")
            if (isStuck) awaitCancellation()
            yield()
        }

        override suspend fun close() {
            outbound.close()
        }
    }

    private class Side(val pipe: Pipe, val engine: SSLEngine) {
        val stream = TlsStream(pipe, engine)

        suspend fun readExactly(count: Int) = TlsConnection(stream, pipe.remote, PeerIdentity.None).readExactly(count)
        suspend fun readOne() = stream.read(ByteArray(1), 0, 1)
    }

    private val authority = TestCertificates.authority("kcoap test CA")
    private val identity = TestCertificates.issue(authority, "server", dnsNames = listOf("device.example")).identity()
    private val versions = listOf("TLSv1.2", "TLSv1.3")

    private fun sides(version: String): Pair<Side, Side> {
        val up = Channel<ByteArray>(Channel.UNLIMITED)
        val down = Channel<ByteArray>(Channel.UNLIMITED)
        val trust = TlsTrust.Anchors(listOf(authority.certificate)).trustManager()
        val client = tlsContext(null, ServerCertificateCheck(trust, "device.example", null)).clientEngine("device.example", Alpn.Platform)
        val server = tlsContext(identity, null).serverEngine(TlsClientCertificates.NotRequested, Alpn.Platform)
        client.enabledProtocols = arrayOf(version)
        return Side(Pipe(down, up), client) to Side(Pipe(up, down), server)
    }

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
            val message = ByteArray(40_000) { (it * 7).toByte() }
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
        repeat(2) { assertEquals(-1, server.readOne()) }
        // The other direction is still open in TLS 1.3, and one more message must not make the engine talk for ever.
        runCatching { server.stream.write(byteArrayOf(3)) }
        server.stream.close()
        server.stream.close()
        assertEquals(-1, client.readOne())
        assertFailsWith<IOException> { client.stream.write(byteArrayOf(1)) }
    }

    /** RFC 8446 §6.1: a stream that ends without close_notify may have been cut, and says so each time. */
    @Test
    fun rfc8446Section6_1AStreamThatIsCutOffFails() = connected { _, client, server ->
        client.stream.write(byteArrayOf(1, 2))
        client.pipe.close()
        assertContentEquals(byteArrayOf(1, 2), server.readExactly(2))
        repeat(2) {
            val error = assertFailsWith<SSLException> { server.readOne() }
            assertTrue("without TLS close_notify" in error.message.orEmpty(), error.message)
        }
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
        assertTrue("bad_record_mac" in error.message.orEmpty(), "$version: ${error.message}")
    }

    @Test
    fun bytesThatAreNoTlsFailTheHandshake() = real {
        val (client, server) = sides("TLSv1.3")
        client.pipe.write("GET / HTTP/1.1\r\n\r\n".encodeToByteArray())
        assertFailsWith<SSLException> { server.stream.handshake(5.seconds) }
        // The alert went out, and the client had its time to close before the server did.
        assertEquals(1, server.pipe.written.size)
        val (silent, waiting) = sides("TLSv1.3")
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
        val (_, server) = sides("TLSv1.3")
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
            asking.engine.beginHandshake()
            if (version == "TLSv1.3") {
                asking.stream.write(byteArrayOf(5))
                val before = asked.pipe.written.size
                assertContentEquals(byteArrayOf(5), asked.readExactly(1))
                assertEquals(before + 1, asked.pipe.written.size, "answered at once")
                asked.stream.write(byteArrayOf(6))
                assertContentEquals(byteArrayOf(6), asking.readExactly(1))
            } else {
                // The engine of the asking side is in a handshake now, so its stream cannot send the request.
                val hello = ByteArray(20_000)
                val result = asking.engine.wrap(java.nio.ByteBuffer.allocate(0), java.nio.ByteBuffer.wrap(hello))
                asking.pipe.write(hello.copyOf(result.bytesProduced()))
                val error = assertFailsWith<SSLException> { asked.readOne() }
                assertTrue("renegotiation" in error.message.orEmpty(), error.message)
                break
            }
        }
    }

    /** What waits for a peer that does not read must not keep the close waiting. */
    @Test
    fun aCloseDoesNotWaitForAWriterThatIsStuck() = connected { _, client, _ ->
        client.pipe.isStuck = true
        coroutineScope {
            val writing = launch { client.stream.write(byteArrayOf(1)) }
            yield()
            val closing = async { client.stream.close() }
            closing.await()
            writing.cancel()
        }
    }

    /** A key manager without a key for the client's algorithms, and one that breaks. */
    @Test
    fun aServerThatCannotSignRefusesTheHandshake() = real {
        val up = Channel<ByteArray>(Channel.UNLIMITED)
        val server = tlsContext(null, null).serverEngine(TlsClientCertificates.NotRequested, Alpn.Platform)
        val (client, _) = sides("TLSv1.3")
        coroutineScope {
            launch { assertFailsWith<SSLException> { client.stream.handshake(300.milliseconds) } }
            up.send(client.awaitHello())
            assertFailsWith<SSLHandshakeException> { TlsStream(Pipe(up, Channel(Channel.UNLIMITED)), server).handshake(5.seconds) }
        }
    }

    private suspend fun Side.awaitHello(): ByteArray {
        while (pipe.written.isEmpty()) yield()
        return pipe.written.first()
    }
}
