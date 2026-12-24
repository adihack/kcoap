package dev.kcoap.transport.ktor

import java.io.IOException
import java.nio.ByteBuffer
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLEngineResult
import javax.net.ssl.SSLEngineResult.HandshakeStatus
import javax.net.ssl.SSLEngineResult.Status
import javax.net.ssl.SSLException
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLSession
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.channels.Channel

/**
 * What engines of the platforms say that the two at hand do not, or not on demand. The states are those of Conscrypt's
 * `ConscryptEngine` in AOSP, by the versions of Android named here.
 */
class TlsEngineStatesTest {
    /** An engine whose [wraps] come one after the other, each with the status that the engine has from then on. */
    private class ScriptedEngine(
        private var status: HandshakeStatus,
        private vararg val wraps: Pair<SSLEngineResult, HandshakeStatus>,
        private val failure: SSLException? = null,
    ) : SSLEngine() {
        private val session = tlsContext(null, null).createSSLEngine().session

        /** How often it was asked to wrap. */
        var asked = 0
            private set

        override fun wrap(sources: Array<out ByteBuffer>?, offset: Int, length: Int, destination: ByteBuffer): SSLEngineResult {
            val (result, next) = wraps[minOf(asked++, wraps.lastIndex)]
            repeat(result.bytesProduced()) { destination.put(ALERT) }
            status = next
            return result
        }

        override fun unwrap(source: ByteBuffer?, destinations: Array<out ByteBuffer>?, offset: Int, length: Int): SSLEngineResult =
            throw failure ?: SSLException("nothing to unwrap")

        override fun getHandshakeStatus(): HandshakeStatus = status
        override fun getSession(): SSLSession = session
        override fun beginHandshake() = Unit
        override fun closeOutbound() = Unit
        override fun closeInbound() = Unit
        override fun getDelegatedTask(): Runnable? = null
        override fun isInboundDone() = false
        override fun isOutboundDone() = false
        override fun getSupportedCipherSuites(): Array<String> = emptyArray()
        override fun getEnabledCipherSuites(): Array<String> = emptyArray()
        override fun setEnabledCipherSuites(suites: Array<out String>?) = Unit
        override fun getSupportedProtocols(): Array<String> = emptyArray()
        override fun getEnabledProtocols(): Array<String> = emptyArray()
        override fun setEnabledProtocols(protocols: Array<out String>?) = Unit
        override fun setUseClientMode(mode: Boolean) = Unit
        override fun getUseClientMode() = true
        override fun setNeedClientAuth(need: Boolean) = Unit
        override fun getNeedClientAuth() = false
        override fun setWantClientAuth(want: Boolean) = Unit
        override fun getWantClientAuth() = false
        override fun setEnableSessionCreation(flag: Boolean) = Unit
        override fun getEnableSessionCreation() = true
    }

    private val sent = Channel<ByteArray>(Channel.UNLIMITED)

    /** A stream to a peer that has gone, so that nobody waits for it. */
    private fun streamOf(engine: SSLEngine) = TlsStream(MemoryPipe(Channel<ByteArray>().apply { close() }, sent), engine)

    private fun wrote(status: Status, handshake: HandshakeStatus, bytes: Int = 0) = SSLEngineResult(status, handshake, 0, bytes)

    /** Every Android: after the peer's last flight, one wrap without bytes says that the handshake is over. */
    @Test
    fun aHandshakeCanEndWithAWrapThatSendsNothing() = real {
        val engine = ScriptedEngine(HandshakeStatus.NEED_WRAP, wrote(Status.OK, HandshakeStatus.FINISHED) to HandshakeStatus.NOT_HANDSHAKING)
        streamOf(engine).handshake(5.seconds)
        assertEquals(1, engine.asked)
        assertTrue(sent.isEmpty)
    }

    /** An engine that is closed says CLOSED and no handshake is going on, which is no handshake that succeeded. */
    @Test
    fun aWrapOfAClosedEngineEndsTheHandshake() = real {
        for (bytes in listOf(0, 7)) {
            val engine = ScriptedEngine(HandshakeStatus.NEED_WRAP, wrote(Status.CLOSED, HandshakeStatus.NOT_HANDSHAKING, bytes) to HandshakeStatus.NOT_HANDSHAKING)
            val error = assertFailsWith<SSLHandshakeException>("$bytes bytes") { streamOf(engine).handshake(5.seconds) }
            assertEquals("The peer ended the connection during the TLS handshake", error.message)
        }
    }

    /** No engine should; one that did would keep a thread busy until the time for the handshake is up, or for ever. */
    @Test
    fun anEngineThatAsksForWrapsWithoutEndFailsTheHandshake() = real {
        val engine = ScriptedEngine(HandshakeStatus.NEED_WRAP, wrote(Status.OK, HandshakeStatus.NEED_WRAP) to HandshakeStatus.NEED_WRAP)
        val error = assertFailsWith<SSLException> { streamOf(engine).handshake(5.seconds) }
        assertTrue("has nothing" in error.message.orEmpty(), error.message)
        assertTrue(engine.asked < 5, "${engine.asked}")
    }

    /** Android 9 and later: close_notify is there after closeOutbound, though the engine does not say NEED_WRAP. */
    @Test
    fun closeNotifyIsAskedFor() = real {
        val engine = ScriptedEngine(HandshakeStatus.NOT_HANDSHAKING, wrote(Status.CLOSED, HandshakeStatus.NOT_HANDSHAKING, 7) to HandshakeStatus.NOT_HANDSHAKING)
        streamOf(engine).close()
        assertContentEquals(ByteArray(7) { ALERT }, sent.receive())
        assertTrue(sent.receiveCatching().isClosed, "then the connection closes")
        assertEquals(1, engine.asked)
    }

    /** Android 8.0 and 8.1 free the native engine in closeOutbound, and have no close_notify any more. */
    @Test
    fun anEngineWithoutCloseNotifyClosesToo() = real {
        val engine = ScriptedEngine(HandshakeStatus.NOT_HANDSHAKING, wrote(Status.CLOSED, HandshakeStatus.NOT_HANDSHAKING) to HandshakeStatus.NOT_HANDSHAKING)
        streamOf(engine).close()
        assertTrue(sent.receiveCatching().isClosed)
        assertEquals(1, engine.asked)
    }

    /** An alert that waits behind much else needs a larger buffer, and is not forgotten over that. */
    @Test
    fun anAlertThatNeedsALargerBufferGoesOut() = real {
        val engine = ScriptedEngine(
            HandshakeStatus.NEED_UNWRAP,
            wrote(Status.BUFFER_OVERFLOW, HandshakeStatus.NOT_HANDSHAKING) to HandshakeStatus.NOT_HANDSHAKING,
            wrote(Status.CLOSED, HandshakeStatus.NOT_HANDSHAKING, 7) to HandshakeStatus.NOT_HANDSHAKING,
            failure = SSLHandshakeException("refused"),
        )
        assertEquals("refused", assertFailsWith<IOException> { streamOf(engine).handshake(5.seconds) }.message)
        assertContentEquals(ByteArray(7) { ALERT }, sent.receive())
    }

    private companion object {
        const val ALERT: Byte = 21
    }
}
