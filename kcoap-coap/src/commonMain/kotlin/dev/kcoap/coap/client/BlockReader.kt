package dev.kcoap.coap.client

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.stack.Blockwise
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.common.toHex
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.withContext

/**
 * The body of a response that starts with [head], block by block (RFC 7959 §2.4), for [CoapClient.download]: a block is
 * asked for when its piece is, and only the place reached is kept. [request] is the request that the follow-ups repeat.
 *
 * What [BlockwiseClient.fetch] does with the whole body in memory cannot be done here. When the representation changes, the
 * pieces of the old one are with the application already, so the download fails instead of starting over. On the other
 * hand a block that failed can be asked for again, since asking changes nothing.
 *
 * [call] keeps the requests in one security context ([ProtectedCall]), null without message security. In another one the
 * download goes on all the same: the ETag says whether it is still the same body.
 */
internal class BlockReader(
    private val client: CoapClient,
    private val peer: Endpoint,
    private val request: CoapMessage,
    private val head: CoapMessage,
    private val confirmable: Boolean,
    private val call: ProtectedCall?,
) : StreamedResponse.PieceSource {
    private val blockwise = client.blockwise
    private val etag = head.options.etags.firstOrNull()?.toHex()

    /** The latest block, or null for a body that came in one message. */
    private var last: BlockOption? = null

    /** How many bytes were handed out. */
    private var offset = 0L
    private var hasBegun = false
    private var isComplete = false

    init {
        if (!blockwise.asksForLaterBlock(request)) {
            last = head.options.block2?.also { first ->
                if (first.number != 0L) throw blockwise.failed("The body starts with block ${first.number}")
                blockwise.checkBlock(first, head)
            }
        }
    }

    override suspend fun next(give: (ByteArray) -> Unit) {
        if (isComplete) return
        val payload = if (hasBegun) nextBlock() else head.payload
        hasBegun = true
        offset += payload.size
        isComplete = last?.more != true
        if (payload.isNotEmpty()) give(payload)
    }

    private suspend fun nextBlock(): ByteArray {
        val last = checkNotNull(last) { "Only a body in blocks has a next one" }
        // At least one byte more follows.
        Blockwise.checkNumbered(offset + 1, last.size)
        val response = exchange(blockwise.followUp(request, BlockOption(offset / last.size, false, last.sizeExponent)))
        if (!response.code.isSuccess && response.code != head.code) {
            throw blockwise.failed("Block ${offset / last.size} was refused with ${response.code}")
        }
        val block = response.options.block2
        if (block == null || response.options.etags.firstOrNull()?.toHex() != etag) {
            throw blockwise.failed("The representation changed after $offset bytes")
        }
        if (block.offset != offset) throw blockwise.failed("Block ${block.number} does not continue at $offset")
        blockwise.checkBlock(block, response)
        this.last = block
        return response.payload
    }

    /** Asks with [followUp], and once more if the security context of this download is gone. */
    private suspend fun exchange(followUp: CoapMessage): CoapMessage {
        val call = call ?: return client.exchange(peer, followUp, confirmable)
        return withContext(call) {
            try {
                client.exchange(peer, followUp, confirmable)
            } catch (e: CoapException) {
                if (!call.beginsAgainAfter(e)) throw e
                client.exchange(peer, followUp, confirmable)
            }
        }
    }
}
