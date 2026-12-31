package dev.kcoap.transport.ktor.websocket

import dev.kcoap.common.ByteArrayBuilder
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.MessageConnection
import dev.kcoap.transport.PeerIdentity
import io.ktor.client.plugins.websocket.ClientWebSocketSession
import io.ktor.client.plugins.websocket.WebSocketException
import io.ktor.websocket.CloseReason
import io.ktor.websocket.DefaultWebSocketSession
import io.ktor.websocket.Frame
import io.ktor.websocket.FrameTooBigException
import io.ktor.websocket.WebSocketSession
import io.ktor.websocket.close
import kotlin.concurrent.Volatile
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.ClosedSendChannelException
import kotlinx.coroutines.job
import kotlinx.coroutines.withTimeoutOrNull

/**
 * A ktor WebSocket session as a [MessageConnection] for `coap+ws` and `coaps+ws` (RFC 8323 §4), for a
 * client session or a server one. Every CoAP message is one binary frame (§4.2); a fragmented message
 * is reassembled. A text frame is a protocol error that closes the WebSocket with 1003, and the
 * connection reports its end.
 *
 * RFC 8323 §4.4: WebSocket Ping frames SHOULD NOT be used; give the session no ping interval, CoAP's
 * own Ping and Pong test the connection. Construct it for a session whose subprotocol is `coap`.
 *
 * ktor's plugins queue frames without a limit unless told otherwise. Give the plugin `channels { }` with limits, or a
 * peer fills the heap that sends faster than its messages are handled, or that sends WebSocket Pings, which ktor answers
 * by itself, and does not read. Which limits an engine takes differs: [KtorWebSocketConnector] has them for clients, and
 * `coapOverWebSockets` for servers. What this class sends is bounded by [send].
 */
public class KtorWebSocketConnection(
    private val session: WebSocketSession,
    override val remote: Endpoint,
    override val peerIdentity: PeerIdentity = PeerIdentity.None,
) : MessageConnection {
    @Volatile
    private var messageLimit = Long.MAX_VALUE

    /** Set when this side closes the WebSocket: how it ends is no news then. */
    @Volatile
    private var isClosing = false

    /**
     * Sets the frame limit of the session, and that of a message in several frames, to [maxMessageSize], at least
     * 64 KiB: a message that is only a little too large reaches the endpoint, which answers it with an Abort that says
     * so (RFC 8323 §5.6), and a larger one ends the WebSocket with 1009. ktor reads the first frames under the limit
     * of its plugin, so set `maxFrameSize` there too, where the engine has it. ktor cannot set one on OkHttp, which
     * reads a message of any size, nor on the web, where the runtime has its own.
     */
    override fun limitMessageSize(maxMessageSize: Long) {
        messageLimit = maxOf(maxMessageSize, MIN_FRAME_LIMIT)
        try {
            session.maxFrameSize = messageLimit
        } catch (_: WebSocketException) {
            // "Max frame size switch is not supported in Js engine". The endpoint checks each message as well.
        }
    }

    /** What was sent since the session was last flushed, with [FRAME_OVERHEAD] for each message. */
    @Volatile
    private var unflushed = 0L

    /**
     * Sends [message] and, once [FLUSH_AFTER] bytes went out this way, waits until ktor wrote them to its socket. The
     * queues of ktor's plugins are bounded in frames, not bytes, and behind them ktor's JVM writer takes up to 1024
     * frames more, so without this a peer that does not read could make this side keep a thousand large messages. On the
     * web nothing waits: the runtime takes every message and buffers it.
     *
     * @throws ClosedSendChannelException once the WebSocket is closed.
     */
    override suspend fun send(message: ByteArray) {
        session.send(Frame.Binary(true, message))
        unflushed += message.size + FRAME_OVERHEAD
        if (unflushed < FLUSH_AFTER) return
        unflushed = 0
        session.flush()
    }

    /**
     * The next message, or null once this side closed the WebSocket or the peer closed it with 1000, normal closure
     * (RFC 6455 §7.4.1).
     *
     * @throws WebSocketException when it ended in any other way: closed by the peer with another code, which the
     *   message names with the peer's text, lost without a Close frame, or ended because of what the peer sent.
     */
    override suspend fun receive(): ByteArray? {
        var assembled: ByteArrayBuilder? = null
        while (true) {
            val next = session.incoming.receiveCatching()
            when (val frame = next.getOrNull() ?: return endOf(next.exceptionOrNull())) {
                is Frame.Binary -> {
                    if (frame.fin && assembled == null) return frame.data
                    val buffer = assembled ?: ByteArrayBuilder(frame.data.size * 2).also { assembled = it }
                    // Only raw sessions leave the fragments to this class; ktor's default ones check the limit themselves.
                    if (buffer.size.toLong() + frame.data.size > messageLimit) {
                        end(CloseReason(CloseReason.Codes.TOO_BIG, "message above $messageLimit bytes"))
                        throw WebSocketException("The peer sent a message above $messageLimit bytes")
                    }
                    buffer.append(frame.data)
                    if (frame.fin) return buffer.toByteArray()
                }
                is Frame.Text -> {
                    // RFC 8323 §4.2: CoAP messages travel in binary frames only.
                    end(CloseReason(CloseReason.Codes.CANNOT_ACCEPT, "CoAP uses binary frames"))
                    throw WebSocketException("The peer sent a text frame, and CoAP uses binary ones (RFC 8323 §4.2)")
                }
                // Control frames: ktor answers pings itself and ends the session on Close.
                else -> Unit
            }
        }
    }

    /**
     * Null for a normal end of the session, else a [WebSocketException] that says why it ended. [cause] is what ktor
     * closed the queue of frames with. It is never thrown itself: ktor wraps a failed read in a CancellationException,
     * which would look like a cancellation of the caller.
     */
    private suspend fun endOf(cause: Throwable?): ByteArray? {
        if (isClosing) return null
        when (cause) {
            null -> Unit
            is FrameTooBigException -> throw WebSocketException("The peer sent a frame above ${session.maxFrameSize} bytes", cause)
            is CancellationException -> throw WebSocketException("The WebSocket was lost: ${cause.cause?.message ?: cause.message}", cause)
            else -> throw WebSocketException("The WebSocket failed: ${cause.message}", cause)
        }
        // Only a default session knows how it closed; for another one the end of its frames is all there is.
        val closing = (session as? DefaultWebSocketSession)?.closeReason ?: return null
        val reason = withTimeoutOrNull(CLOSE_TIMEOUT) { closing.await() }
        when (reason?.code) {
            CloseReason.Codes.NORMAL.code -> return null
            null, ABNORMAL_CLOSURE -> throw WebSocketException("The WebSocket was lost without a Close frame")
            else -> {
                val name = reason.knownReason?.let { " $it" }.orEmpty()
                val text = reason.message.takeIf { it.isNotEmpty() }?.let { ": $it" }.orEmpty()
                throw WebSocketException("The peer closed the WebSocket with ${reason.code}$name$text")
            }
        }
    }

    /**
     * Closes the WebSocket with 1000 and waits for the peer's Close frame (RFC 6455 §7.1.2), for a second at most: a
     * peer that takes or answers nothing is cut off, with what is still queued for it. ktor's CIO engine keeps the
     * socket of one that takes nothing until that peer goes away or the client or server under it closes.
     */
    override suspend fun close() {
        isClosing = true
        end(CloseReason(CloseReason.Codes.NORMAL, ""))
    }

    /** Closes the WebSocket for [reason], within the limits of [close]. */
    internal suspend fun end(reason: CloseReason) {
        var ended = false
        try {
            ended = withTimeoutOrNull(CLOSE_TIMEOUT) {
                // Fails quietly when the WebSocket is closed already.
                session.close(reason)
                if (session is DefaultWebSocketSession) session.coroutineContext.job.join()
            } != null
        } finally {
            // Also when the caller was cancelled meanwhile, since nobody else ends the session.
            if (!ended) cutOff()
        }
    }

    private fun cutOff() {
        session.cancel()
        // The coroutines that read and write a client's connection belong to its call.
        if (session is ClientWebSocketSession) session.call.cancel()
    }

    override fun toString(): String = "KtorWebSocketConnection($remote)"

    internal companion object {
        private const val MIN_FRAME_LIMIT = 64L * 1024

        /** Small messages go out together, without a wait for each. */
        private const val FLUSH_AFTER = 64L * 1024

        /** What a queued frame costs on the heap beside its bytes, about. */
        private const val FRAME_OVERHEAD = 64

        /** RFC 6455 §7.4.1: no Close frame came; ktor reports it as this code. */
        private const val ABNORMAL_CLOSURE: Short = 1006
        val CLOSE_TIMEOUT = 1.seconds
    }
}
