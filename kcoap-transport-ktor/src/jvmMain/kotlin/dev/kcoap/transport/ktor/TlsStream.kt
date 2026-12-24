package dev.kcoap.transport.ktor

import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLEngineResult.HandshakeStatus
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import kotlin.concurrent.Volatile
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * TLS over the byte stream [raw]. The platform's TLS, [engine], does the protocol; it takes and gives records in memory,
 * and this moves them. One coroutine may read while another writes and a third closes.
 *
 * It holds one record received and one decrypted, and while it writes a message, that message encrypted.
 *
 * [raw] must take all bytes of a write before that suspends for the first time, as the connections of [connectTcp] do: a
 * record that was encrypted has to go out, whatever happens to the coroutine that writes it.
 */
internal class TlsStream(private val raw: ByteStreamConnection, private val engine: SSLEngine) {
    private val readLock = Mutex()
    private val writeLock = Mutex()

    /** The bytes from [raw] that are still encrypted, the first [receivedCount] of [received]. */
    private var received = ByteArray(engine.session.packetBufferSize)
    private var receivedCount = 0

    /** What is decrypted and not read yet, from [plainStart] to [plainEnd] in [plain]. */
    private var plain = ByteArray(engine.session.applicationBufferSize)
    private var plainStart = 0
    private var plainEnd = 0

    private var isEstablished = false

    /** Why nothing more can be read. */
    private var failure: IOException? = null

    @Volatile
    private var isClosed = false

    private val closing = Closing {
        try {
            withTimeoutOrNull(NOTIFY_TIMEOUT) {
                writeLock.withLock {
                    engine.closeOutbound()
                    send(NOTHING)
                }
            }
        } catch (e: IOException) {
            // The peer has gone, or the engine has failed and told it so.
        } finally {
            raw.close()
        }
    }

    /**
     * Runs the handshake, in [timeout] at most.
     *
     * @throws SSLException when it fails, which the peer was told with a fatal alert, or takes too long.
     * @throws IOException when [raw] fails.
     */
    suspend fun handshake(timeout: Duration) {
        try {
            withTimeoutOrNull(timeout) { shakeHands() } ?: throw SSLException("The TLS handshake took more than $timeout")
        } catch (e: CancellationException) {
            throw e
        } catch (e: SSLException) {
            refuse()
            throw e
        } catch (e: RuntimeException) {
            // A key or provider that cannot do what the handshake needs.
            refuse()
            throw SSLHandshakeException("The TLS handshake failed: ${e.message}").apply { initCause(e) }
        }
        isEstablished = true
    }

    /**
     * Ends the handshake with an alert, and gives the peer a moment to close first. It may be sending still, and a
     * socket that is closed meanwhile answers that with a reset, which can keep the peer from reading the alert.
     */
    private suspend fun refuse() {
        if (!sendAlert()) return
        try {
            withTimeoutOrNull(NOTIFY_TIMEOUT) {
                // Bounded, for a peer that never stops.
                for (i in 1..16) if (raw.read(received, 0, received.size) < 0) break
            }
        } catch (e: IOException) {
            // It has gone.
        }
    }

    private suspend fun shakeHands() {
        engine.beginHandshake()
        while (true) {
            val goesOn = when (engine.handshakeStatus) {
                HandshakeStatus.NEED_TASK -> true.also { runTasks() }
                HandshakeStatus.NEED_WRAP -> writeLock.withLock { send(NOTHING) }
                HandshakeStatus.NEED_UNWRAP -> receiveRecord() != null
                else -> return
            }
            if (!goesOn) throw SSLHandshakeException(ENDED_IN_HANDSHAKE)
        }
    }

    /** Certificates are checked and signatures made here, which takes long enough to keep the caller's thread free of it. */
    private suspend fun runTasks() = withContext(Dispatchers.IO) {
        while (true) (engine.delegatedTask ?: break).run()
    }

    /**
     * As [ByteStreamConnection.read]. The end of the stream is the peer's close_notify and nothing else: anybody on the
     * path can end the TCP connection, and make a message look like the last one (RFC 8446 §6.1).
     *
     * @throws SSLException when the peer sent a fatal alert, the stream ended without close_notify, or a record does
     *   not authenticate; from then on always.
     */
    suspend fun read(into: ByteArray, offset: Int, length: Int): Int = readLock.withLock {
        if (length == 0) return 0
        if (isClosed) return -1
        try {
            failure?.let { throw it }
            while (plainStart == plainEnd) if (!receiveData()) return -1
        } catch (e: IOException) {
            if (isClosed) return -1
            if (failure == null) {
                failure = e
                sendAlert()
            }
            throw e
        }
        val count = minOf(length, plainEnd - plainStart)
        plain.copyInto(into, offset, plainStart, plainStart + count)
        plainStart += count
        count
    }

    /** Takes a record after the handshake, which may bring data; false when it was the peer's close_notify. */
    private suspend fun receiveData(): Boolean {
        val result = receiveRecord() ?: return false
        if (result.handshakeStatus == HandshakeStatus.NOT_HANDSHAKING || result.handshakeStatus == HandshakeStatus.FINISHED) return true
        // Only TLS 1.3 has handshake messages here that are none of a new handshake: tickets and new keys (RFC 8446 §4.6).
        if (engine.session.protocol != TLS_1_3) throw SSLException("The peer asked for a TLS renegotiation, which is refused (RFC 9325 §3.5)")
        runTasks()
        // The answer to a change of keys. Waiting here for a writer keeps a peer that asks again and again, and does not
        // read, from piling up answers.
        writeLock.withLock { send(NOTHING) }
        return true
    }

    /** Decrypts the next record into [plain], which must be empty; null when the peer has closed the stream. */
    private suspend fun receiveRecord(): SSLEngineResult? {
        while (true) {
            val result = engine.unwrap(ByteBuffer.wrap(received, 0, receivedCount), ByteBuffer.wrap(plain))
            received.copyInto(received, 0, result.bytesConsumed(), receivedCount)
            receivedCount -= result.bytesConsumed()
            plainStart = 0
            plainEnd = result.bytesProduced()
            when (result.status!!) {
                SSLEngineResult.Status.OK -> return result
                SSLEngineResult.Status.CLOSED -> return null
                SSLEngineResult.Status.BUFFER_UNDERFLOW -> receive()
                SSLEngineResult.Status.BUFFER_OVERFLOW -> plain = ByteArray(largerThan(plain.size, engine.session.applicationBufferSize))
            }
        }
    }

    private suspend fun receive() {
        if (receivedCount == received.size) received = received.copyOf(largerThan(received.size, engine.session.packetBufferSize))
        val count = raw.read(received, receivedCount, received.size - receivedCount)
        if (count >= 0) {
            receivedCount += count
        } else if (isEstablished) {
            throw SSLException("The connection ended without TLS close_notify; it may have been cut off (RFC 8446 §6.1)")
        } else {
            throw SSLHandshakeException(ENDED_IN_HANDSHAKE)
        }
    }

    /**
     * Writes all of [bytes].
     *
     * @throws IOException when the connection is closed or fails.
     */
    suspend fun write(bytes: ByteArray) {
        writeLock.withLock {
            if (isClosed) throw IOException("The connection is closed")
            val source = ByteBuffer.wrap(bytes)
            send(source)
            if (source.hasRemaining()) throw IOException("The TLS connection is closed")
        }
    }

    /**
     * Sends [source], and what the engine has to say itself: its part of the handshake, new keys, alerts. All of it goes
     * to [raw] at once. Needs [writeLock]. Returns false when there was nothing to send.
     */
    private suspend fun send(source: ByteBuffer): Boolean {
        val records = ByteArrayOutputStream()
        var record = ByteArray(engine.session.packetBufferSize)
        while (source.hasRemaining() || engine.handshakeStatus == HandshakeStatus.NEED_WRAP) {
            val result = engine.wrap(source, ByteBuffer.wrap(record))
            records.write(record, 0, result.bytesProduced())
            if (result.status == SSLEngineResult.Status.BUFFER_OVERFLOW) {
                record = ByteArray(largerThan(record.size, engine.session.packetBufferSize))
            } else if (result.status == SSLEngineResult.Status.CLOSED || result.bytesProduced() == 0) {
                break
            }
        }
        if (records.size() == 0) return false
        raw.write(records.toByteArray())
        return true
    }

    /**
     * Sends the alert that the engine has ready for the peer when it has failed; false when there is none. What it failed
     * of matters more than whether the alert arrives.
     */
    private suspend fun sendAlert(): Boolean = try {
        withTimeoutOrNull(NOTIFY_TIMEOUT) { writeLock.withLock { send(NOTHING) } } ?: false
    } catch (e: IOException) {
        // The connection is gone too.
        false
    }

    /** The engine names the size it needs, but not always for the record at hand. */
    private fun largerThan(size: Int, wanted: Int): Int {
        if (size >= MAX_RECORD) throw SSLException("A TLS record of more than $MAX_RECORD bytes")
        return if (wanted > size) wanted else 2 * size
    }

    /**
     * Sends close_notify after everything that was written, and closes [raw], which delivers it. The peer's own
     * close_notify is not waited for (RFC 8446 §6.1): what it still sends, nobody would read.
     */
    suspend fun close() {
        isClosed = true
        closing.await()
    }

    private companion object {
        const val TLS_1_3 = "TLSv1.3"
        const val ENDED_IN_HANDSHAKE = "The peer ended the connection during the TLS handshake"

        /** Far above RFC 8446 §5.2's 16 640 bytes, and those of peers that send more than they may. */
        const val MAX_RECORD = 1 shl 16

        /** How long a peer that does not read can keep an alert or the close waiting, before the close of [raw]. */
        val NOTIFY_TIMEOUT = 1.seconds

        val NOTHING: ByteBuffer = ByteBuffer.allocate(0)
    }
}

/** [stream] after its handshake, as the connection an endpoint gets. */
internal class TlsConnection(
    private val stream: TlsStream,
    override val remote: Endpoint,
    override val peerIdentity: PeerIdentity,
) : ByteStreamConnection {
    override suspend fun read(into: ByteArray, offset: Int, length: Int): Int = stream.read(into, offset, length)

    override suspend fun write(bytes: ByteArray): Unit = stream.write(bytes)

    override suspend fun close(): Unit = stream.close()

    override fun toString(): String = "KtorTlsConnection($remote)"
}
