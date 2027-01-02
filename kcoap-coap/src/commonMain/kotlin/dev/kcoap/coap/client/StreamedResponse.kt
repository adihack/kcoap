package dev.kcoap.coap.client

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.common.ByteArrayBuilder
import dev.kcoap.common.KcoapException
import kotlin.concurrent.Volatile
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * A response whose [body] comes in pieces while the application takes it, from [CoapClient.download]. [code] and [options]
 * are those of its first block, so an error is known before anything of the body is stored.
 *
 * @property options without the options that only describe a block.
 * @property size how many bytes the body has, or null when the server did not say. Nothing makes a server keep to it.
 */
public class StreamedResponse internal constructor(
    public val code: CoapCode,
    public val options: OptionSet,
    public val size: Long?,
    private val maxHeldSize: Int,
    private val source: PieceSource,
) {
    /** Where the pieces of a body come from, in order; each is asked for when the one before is done with. */
    internal fun interface PieceSource {
        /**
         * Calls [give] with the next piece, which is not empty, or returns without after the last. It counts as given from
         * then on, also if this is cancelled before it returns.
         */
        suspend fun next(give: (ByteArray) -> Unit)
    }

    private class Piece(val bytes: ByteArray) {
        var isGiven = false
    }

    private val lock = Mutex()

    /** A piece that came just when the application stopped waiting for it, which gets it when it collects again. */
    @Volatile
    private var returned: Piece? = null

    @Volatile
    private var isOver = false

    /** Whether the code is 2.xx. */
    public val isSuccess: Boolean get() = code.isSuccess

    /** The Content-Format option, or null. */
    public val contentFormat: Int? get() = options.contentFormat

    /**
     * The bytes of the body in order, in pieces of any size, none when it is empty. The next block is asked for when the
     * collector is done with the last piece, so a slow one slows the server down instead of filling the memory.
     *
     * The body goes by once: collected again, it goes on where it stopped. With Block-wise transfer that holds after a
     * failure too, such as a server out of reach for a while, so `retryWhen` and the like resume a download.
     *
     * Collecting fails with a [CoapException], with [CoapException.Reason.BLOCKWISE_FAILED] when the server's resource
     * changed meanwhile or it refuses a block: what came so far is then part of a body that is gone. It works as long as
     * the block of [CoapClient.download] runs.
     */
    public val body: Flow<ByteArray> = flow {
        while (true) {
            check(!isOver) { "The body of a response can be read in the block of download() only" }
            val piece = next() ?: break
            try {
                emit(piece)
            } finally {
                if (!piece.isGiven) returned = piece
            }
        }
    }.map { piece ->
        // Nothing can be cancelled between here and the collector.
        piece.isGiven = true
        piece.bytes
    }

    private suspend fun next(): Piece? = lock.withLock {
        if (returned == null) source.next { returned = Piece(it) }
        returned.also { returned = null }
    }

    /**
     * This response with what is left of its body in memory, for one that is known to be small, such as an error with its
     * diagnostic text.
     *
     * @throws CoapException with [CoapException.Reason.BLOCKWISE_FAILED] when it is larger than
     *   [CoapClientConfig.maxResponseBodySize].
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun toResponse(): CoapResponse {
        val held = ByteArrayBuilder()
        body.collect { piece ->
            if (held.size + piece.size > maxHeldSize) {
                val what = "The response body exceeds $maxHeldSize bytes"
                throw CoapException(what, CoapException.Reason.BLOCKWISE_FAILED)
            }
            held.append(piece)
        }
        return CoapResponse(code, options, held.toByteArray())
    }

    /** Nothing of the body can be read any more. */
    internal fun close() {
        isOver = true
    }

    /** `2.05 Content [Content-Format: 42], a body of 1048576 bytes` */
    override fun toString(): String = buildString {
        append(code)
        if (!options.isEmpty()) append(' ').append(options)
        append(", a body of ").append(size ?: "unknown").append(" bytes")
    }

    internal companion object {
        /** What describes a block of a body, and not the body. */
        private val OF_A_BLOCK = listOf(
            CoapOptions.BLOCK1, CoapOptions.BLOCK2, CoapOptions.Q_BLOCK1, CoapOptions.Q_BLOCK2, CoapOptions.SIZE2,
        ).map { it.number }

        fun withoutBlockOptions(options: OptionSet): OptionSet =
            options.toBuilder().apply { OF_A_BLOCK.forEach { remove(it) } }.build()
    }
}
