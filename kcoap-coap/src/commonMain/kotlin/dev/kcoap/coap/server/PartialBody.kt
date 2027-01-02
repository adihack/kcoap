package dev.kcoap.coap.server

import dev.kcoap.coap.stack.OperationKey
import dev.kcoap.coap.stack.QBlock1Receiver
import dev.kcoap.transport.Endpoint
import kotlin.time.Duration

/**
 * A Q-Block1 upload the server is assembling (RFC 9177 §4.3): the [receiver] that holds its blocks and decides
 * every answer, the operation it belongs to ([key]: peer, security identity, method and options, Request-Tag
 * included) and the timer that runs the receiver's NON_RECEIVE_TIMEOUT ladder or NON_PARTIAL_TIMEOUT. Guarded
 * by [QBlockServer]'s lock.
 *
 * One whose handler takes the body in pieces has a [stream], from the first block that was taken on.
 */
internal class PartialBody(
    val key: OperationKey,
    val receiver: QBlock1Receiver<QBlockRequest>,
) : TimedBody() {
    val peer: Endpoint get() = key.peer

    var stream: RequestBodyStream? = null

    /** The pieces the handler has not come back for, oldest first. */
    private val waiting = ArrayDeque<RequestBodyStream.Piece>()

    /** Whether the handler is more than [blocks] behind what it got. */
    fun isBehind(blocks: Int): Boolean = waiting.size > blocks

    /** How many bytes of the body are here. */
    val heldBytes: Long get() = receiver.heldBytes + waiting.sumOf { it.bytes.size }

    /** Tells the [receiver] how far the handler is, before it decides anything. */
    fun settle(now: Duration) {
        // A handler that has its answer comes back for nothing more.
        if (stream?.answerNow() != null) waiting.clear()
        while (waiting.firstOrNull()?.isTaken?.isCompleted == true) waiting.removeFirst()
        receiver.onTaken(now, waiting.size)
    }

    /** Hands the blocks that are next in the body to the handler; returns the last of them, or null without any. */
    fun feed(): RequestBodyStream.Piece? {
        val stream = stream ?: return null
        val pieces = receiver.takeReady().map(stream::offer)
        waiting += pieces
        if (receiver.isComplete) stream.end()
        return pieces.lastOrNull()
    }

    /** The handler gets no more of a body that is dropped before its end. */
    override fun drop() {
        super.drop()
        if (!receiver.isComplete) stream?.abandon("The upload did not reach its end")
    }

    override fun toString(): String = "PartialBody($peer, $receiver)"
}
