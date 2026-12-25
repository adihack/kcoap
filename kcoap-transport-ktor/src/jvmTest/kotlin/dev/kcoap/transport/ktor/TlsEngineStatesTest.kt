package dev.kcoap.transport.ktor

import java.io.IOException
import java.io.EOFException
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
    /**
     * An engine whose [wraps] come one after the other, each with the status that the engine has from then on, and break
     * when there are none. It unwraps [unwraps], and then fails with [failure], or with the last of them again and again
     * when [isStuck]. With [repeatsFailure] it first throws [failure] once more when it is asked to wrap.
     */
    private class ScriptedEngine(
        private var status: HandshakeStatus,
        private vararg val wraps: Pair<SSLEngineResult, HandshakeStatus>,
        private val unwraps: List<SSLEngineResult> = emptyList(),
        private val failure: SSLException = SSLException("nothing to unwrap"),
        version: String = "TLSv1.3",
        private val isStuck: Boolean = false,
        private var repeatsFailure: Boolean = false,
    ) : SSLEngine() {
        private val session = object : SSLSession by tlsContext(null, null).createSSLEngine().session {
            override fun getProtocol() = version
        }
        private val received = unwraps.iterator()

        /** How often it was asked to wrap. */
        var asked = 0
            private set

        override fun wrap(sources: Array<out ByteBuffer>?, offset: Int, length: Int, destination: ByteBuffer): SSLEngineResult {
            if (repeatsFailure) throw failure.also { repeatsFailure = false }
            check(wraps.isNotEmpty()) { "broken" }
            val (result, next) = wraps[minOf(asked++, wraps.lastIndex)]
            sources!![offset].apply { position(position() + result.bytesConsumed()) }
            repeat(result.bytesProduced()) { destination.put(ALERT) }
            status = next
            return result
        }

        override fun unwrap(source: ByteBuffer?, destinations: Array<out ByteBuffer>?, offset: Int, length: Int): SSLEngineResult = when {
            received.hasNext() -> received.next()
            !isStuck -> throw failure
            // A test cannot end a loop that never suspends, so this does.
            stuck++ < 1000 -> unwraps.last()
            else -> throw AssertionError("asked again and again")
        }
        private var stuck = 0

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

    /**
     * Android 8.1 throws for the peer's close_notify (RFC 8446 §6.1). It is no cut: the engine sees records only, and
     * not that the connection has ended.
     */
    @Test
    fun aCloseNotifyThatIsThrownIsTheEndOfTheStream() = real {
        val thrown = SSLException(EOFException("Read error"))
        val stream = streamOf(ScriptedEngine(HandshakeStatus.NOT_HANDSHAKING, failure = thrown))
        stream.handshake(5.seconds)
        repeat(2) { assertEquals(-1, stream.read(ByteArray(1), 0, 1)) }
        assertTrue(sent.isEmpty)

        val early = streamOf(ScriptedEngine(HandshakeStatus.NEED_UNWRAP, failure = thrown))
        val error = assertFailsWith<SSLHandshakeException> { early.handshake(5.seconds) }
        assertEquals("The peer ended the connection during the TLS handshake", error.message)
    }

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

    /**
     * Android 8.1, 9 and 10: what is wrong with a record after the handshake the engine does not say. The result has
     * NEED_WRAP, the engine itself has not, and it keeps the alert. That is no renegotiation, and to read on would be to
     * wait for a peer that was never told.
     */
    @Test
    fun aRecordThatOnlyLeavesAnAlertFailsTheStream() = real {
        for (version in listOf("TLSv1.2", "TLSv1.3")) {
            val engine = ScriptedEngine(
                HandshakeStatus.NOT_HANDSHAKING,
                wrote(Status.OK, HandshakeStatus.NOT_HANDSHAKING, 7) to HandshakeStatus.NOT_HANDSHAKING,
                wrote(Status.OK, HandshakeStatus.NOT_HANDSHAKING) to HandshakeStatus.NOT_HANDSHAKING,
                unwraps = listOf(wrote(Status.OK, HandshakeStatus.NEED_WRAP)),
                version = version,
            )
            val stream = streamOf(engine)
            repeat(2) {
                val error = assertFailsWith<SSLException>(version) { stream.read(ByteArray(1), 0, 1) }
                assertEquals("The peer sent a TLS record that is refused", error.message, version)
            }
            assertContentEquals(ByteArray(7) { ALERT }, sent.receive(), version)
            assertTrue(sent.isEmpty, "$version: one alert")
        }
    }

    /**
     * Android 8.0: about a record of 65535 bytes, more than RFC 8446 §5.2 allows, the engine says that all is well, and
     * takes nothing of it, however often it is asked. Anybody on the path can send one, and would keep a thread busy for
     * good.
     */
    @Test
    fun aRecordThatTheEngineNeverTakesFailsTheStream() = real {
        val engine = ScriptedEngine(
            HandshakeStatus.NOT_HANDSHAKING,
            wrote(Status.OK, HandshakeStatus.NOT_HANDSHAKING) to HandshakeStatus.NOT_HANDSHAKING,
            unwraps = listOf(wrote(Status.OK, HandshakeStatus.NOT_HANDSHAKING)),
            isStuck = true,
        )
        val stream = streamOf(engine).apply { handshake(5.seconds) }
        repeat(2) {
            val error = assertFailsWith<SSLException> { stream.read(ByteArray(1), 0, 1) }
            assertEquals("The peer sent a TLS record that is refused", error.message)
        }
    }

    /** In the handshake such an engine gets what the peer sends next, and with it the handshake its end or its timeout. */
    @Test
    fun anEngineThatTakesNothingInTheHandshakeWaitsForMore() = real {
        val nothing = wrote(Status.OK, HandshakeStatus.NEED_UNWRAP)
        val engine = ScriptedEngine(HandshakeStatus.NEED_UNWRAP, unwraps = listOf(nothing), isStuck = true)
        val error = assertFailsWith<SSLHandshakeException> { streamOf(engine).handshake(5.seconds) }
        assertEquals("The peer ended the connection during the TLS handshake", error.message)
    }

    /** Android 8.0: asked for its alert, the engine first throws once more what it failed of. The alert comes after that. */
    @Test
    fun anAlertThatComesAfterTheFailureWasRepeatedGoesOut() = real {
        val engine = ScriptedEngine(
            HandshakeStatus.NEED_UNWRAP,
            wrote(Status.OK, HandshakeStatus.NEED_UNWRAP, 7) to HandshakeStatus.NEED_UNWRAP,
            wrote(Status.OK, HandshakeStatus.NEED_UNWRAP) to HandshakeStatus.NEED_UNWRAP,
            failure = SSLHandshakeException("refused"),
            repeatsFailure = true,
        )
        assertEquals("refused", assertFailsWith<IOException> { streamOf(engine).handshake(5.seconds) }.message)
        assertContentEquals(ByteArray(7) { ALERT }, sent.receive())
    }

    /** The JDK's, when a writer meanwhile sent what the result announced: nothing is wrong, and reading goes on. */
    @Test
    fun whatAWriterHasSentAlreadyIsNoFailure() = real {
        val engine = ScriptedEngine(
            HandshakeStatus.NOT_HANDSHAKING,
            wrote(Status.OK, HandshakeStatus.NOT_HANDSHAKING) to HandshakeStatus.NOT_HANDSHAKING,
            unwraps = listOf(wrote(Status.OK, HandshakeStatus.NEED_WRAP), wrote(Status.CLOSED, HandshakeStatus.NOT_HANDSHAKING)),
        )
        assertEquals(-1, streamOf(engine).read(ByteArray(1), 0, 1), "the close_notify that came next")
        assertTrue(sent.isEmpty)
    }

    /** An engine that breaks once more when it is asked for its alert must not hide why the connection failed. */
    @Test
    fun anEngineThatBreaksOverItsAlertKeepsTheReason() = real {
        val refused = SSLHandshakeException("refused")
        val inHandshake = ScriptedEngine(HandshakeStatus.NEED_UNWRAP, failure = refused)
        assertEquals("refused", assertFailsWith<SSLHandshakeException> { streamOf(inHandshake).handshake(5.seconds) }.message)
        val established = streamOf(ScriptedEngine(HandshakeStatus.NOT_HANDSHAKING, failure = refused))
        assertEquals("refused", assertFailsWith<SSLHandshakeException> { established.read(ByteArray(1), 0, 1) }.message)
        established.close()
        assertTrue(sent.receiveCatching().isClosed, "the connection closes all the same")
    }

    /** Conscrypt can take a message and say BUFFER_OVERFLOW about its record, which must not stay in the engine. */
    @Test
    fun aRecordThatDoesNotFitGoesOutAlthoughTheMessageWasTaken() = real {
        val engine = ScriptedEngine(
            HandshakeStatus.NOT_HANDSHAKING,
            SSLEngineResult(Status.BUFFER_OVERFLOW, HandshakeStatus.NOT_HANDSHAKING, 3, 0) to HandshakeStatus.NOT_HANDSHAKING,
            wrote(Status.OK, HandshakeStatus.NOT_HANDSHAKING, 7) to HandshakeStatus.NOT_HANDSHAKING,
        )
        streamOf(engine).write(ByteArray(3))
        assertEquals(7, sent.receive().size)
    }

    private companion object {
        const val ALERT: Byte = 21
    }
}
