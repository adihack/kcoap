package dev.kcoap.coap.server

import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.stack.CoapException
import kotlin.concurrent.Volatile
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.selects.select

/**
 * A request body on its way from the blocks that bring it to the handler that takes it in pieces
 * ([CoapResource.handleStreamed]). The handler runs in a coroutine of its own ([run]) from the first block to the last, and
 * the requests of the blocks wait for it, each until the handler is done with what it brought ([answerAfter]). So a client
 * that sends the next block once the last one is answered goes as fast as the handler, and nothing piles up here.
 *
 * [offer], [end] and [abandon] are called in order, under the lock of whoever assembles the body.
 */
@OptIn(ExperimentalCoroutinesApi::class)
internal class RequestBodyStream {
    /**
     * A body of at most [maxSize] bytes goes to the handler that [begin] starts, in pieces. [begin] gets the request of
     * the first block, without its payload and the options of the block, but with the Size1 that announces the body. It is
     * called under the lock of whoever assembles the body, so it must not wait for anything.
     */
    class Streaming(val maxSize: Long, val begin: (CoapMessage) -> RequestBodyStream)

    /** Some [bytes] of the body, whether the handler got them, and whether it came back for more after them. */
    class Piece(val bytes: ByteArray) {
        var isGiven = false
        val isTaken = CompletableDeferred<Unit>()
    }

    /** A piece that came just when the handler stopped waiting for it, which gets it when it collects again. */
    @Volatile
    private var returned: Piece? = null

    private val pieces = Channel<Piece>(Channel.UNLIMITED, onUndeliveredElement = { returned = it })
    private val answer = CompletableDeferred<CoapResponse>()

    /** Why the rest of the body will not come, once it is known that it will not. */
    @Volatile
    private var failure: CoapException? = null

    /** Whether the rest of the body will not come, so that nobody waits for an answer of the handler. */
    val isAbandoned: Boolean get() = failure != null

    /** The piece the handler has. */
    private var current: Piece? = null

    /**
     * The body as the handler gets it. It goes by once: who collects it again gets what is left. Asking for more says that
     * the piece before is done with. One that stops asking has maybe seen enough, and its answer tells ([answerAfter]).
     */
    private val body: Flow<ByteArray> = flow {
        while (true) {
            current?.isTaken?.complete(Unit)
            val piece = returned?.also { returned = null } ?: pieces.receiveCatching().getOrNull()
            // Before what still waits here, which is of no use without the rest.
            failure?.let { throw it }
            if (piece == null) break
            try {
                emit(piece)
            } finally {
                if (!piece.isGiven) returned = piece
            }
        }
    }.map { piece ->
        // Nothing can be cancelled between here and the handler.
        piece.isGiven = true
        current = piece
        piece.bytes
    }

    /** Runs [handler] on the body, until it has an answer. It throws nothing but the cancellation of this coroutine. */
    suspend fun run(handler: suspend (Flow<ByteArray>) -> CoapResponse) {
        try {
            answer.complete(handler(body))
        } finally {
            // Cancelled with the server: no request waits for it any more, but neither shall one that came just now.
            answer.cancel()
        }
    }

    /** Hands [bytes], the next ones of the body, to the handler; one that has its answer already gets no more. */
    fun offer(bytes: ByteArray): Piece {
        val piece = Piece(bytes)
        if (answer.isCompleted || bytes.isEmpty() || pieces.trySend(piece).isFailure) piece.isTaken.complete(Unit)
        return piece
    }

    /** Nothing follows: the handler has got the whole body. */
    fun end() {
        pieces.close()
    }

    /** The rest will not come, for [reason], which the handler learns when it asks for more. */
    fun abandon(reason: String) {
        failure = CoapException(reason, CoapException.Reason.BLOCKWISE_FAILED)
        pieces.close()
    }

    /** Waits until the handler wants more than [piece], then null, or has an answer, maybe long before the end: then that. */
    suspend fun answerAfter(piece: Piece): CoapResponse? = select {
        answer.onAwait { it }
        piece.isTaken.onAwait { null }
    }

    /** The answer of the handler if it has one, without waiting. */
    fun answerNow(): CoapResponse? = if (answer.isCompleted && !answer.isCancelled) answer.getCompleted() else null

    /** The answer of the handler, to the whole body. */
    suspend fun answer(): CoapResponse = answer.await()
}
