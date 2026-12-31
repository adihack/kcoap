package dev.kcoap.coap.server

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.stack.BlockSizing
import dev.kcoap.coap.stack.Blockwise
import dev.kcoap.coap.stack.MessageLimits
import dev.kcoap.coap.stack.OperationKey
import dev.kcoap.common.ByteArrayBuilder
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.Volatile
import kotlin.time.Duration
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * The server side of RFC 7959: assembling Block1 request bodies atomically, and serving large responses
 * in Block2 blocks from a cached representation. State is dropped EXCHANGE_LIFETIME after its last use
 * (RFC 7959 §2.4, §2.5) or, as [TransferCache] says, when [CoapServerConfig.maxConcurrentTransfers] is exceeded.
 *
 * Block sizes follow the [MessageLimits] of each peer: its datagram size, or on a connection its
 * Max-Message-Size, with BERT blocks for peers that indicated BERT (RFC 8323 §6).
 */
internal class BlockwiseServer(
    private val config: CoapServerConfig,
    lifetime: Duration,
    /**
     * Derives the ETag of a representation sent in blocks without one, so the client can tell the blocks of different
     * representations apart (RFC 7959 §2.4, RFC 9175 §3.8).
     */
    private val entityTags: EntityTags,
    /** Told that a transfer was kept, so that somebody calls [expire] in time; called under the lock. */
    private val onKept: () -> Unit,
    /** Told of each transfer dropped for a new one, with the peer that lost it; called without the lock. */
    private val onEvicted: (Endpoint) -> Unit,
) {
    private val lock = Mutex()

    /** Runs [action] under [lock], then publishes the sizes [CoapServer.stats] reads. */
    private suspend inline fun <T> locked(action: () -> T): T = lock.withLock {
        try {
            action()
        } finally {
            uploadCount = uploads.size
            representationCount = representations.size
        }
    }

    /**
     * The Block1 uploads being assembled and the Block2 representations kept for their later blocks, for
     * [CoapServer.stats]: written when a section under [lock] ends, and read without it.
     */
    @Volatile
    var uploadCount: Int = 0
        private set

    @Volatile
    var representationCount: Int = 0
        private set
    private val uploads = TransferCache<Upload>(config.maxConcurrentTransfers, lifetime) { it.isUnderWay }
    private val representations = TransferCache<Representation>(config.maxConcurrentTransfers, lifetime) { it.isUnderWay }

    /** @property hasIfNoneMatch whether block 0 had If-None-Match, which holds for the whole body (RFC 7959 §2.10). */
    private class Upload(val hasIfNoneMatch: Boolean) {
        val body = ByteArrayBuilder()

        /** Whether a block after the first came. */
        var isUnderWay = false

        /** The payload of the next block, when the client was asked to send that block again ([awaitRepeat]). */
        var repeated: ByteArray? = null
    }

    /** The whole [response] whose blocks a client fetches. */
    private class Representation(val response: CoapResponse) {
        /** Whether the client asked for a block after the first, and not yet for the last. */
        var isUnderWay = false
    }

    sealed interface Block1Result {
        /** Answer this block with [response]: 2.31 Continue or an error. */
        class Respond(val response: CoapResponse) : Block1Result

        /** The last block arrived: [request] carries the whole body; [control] goes into the final response. */
        class Assembled(val request: CoapMessage, val control: BlockOption) : Block1Result
    }

    /**
     * The client is asked to send [block] of an upload again with an Echo value (RFC 9175 §2.3): its repeat has to have the
     * same [payload]. libcoap 4.3.5b sends the payload of the first block again under the number of the later one, and the
     * handler would run on a body the client never had; such a repeat ends the upload with 4.08 instead.
     *
     * So a block without an Echo value that was held back since an older upload can end this one, but never gets into it.
     * Whoever holds back messages can end an upload anyway, by not delivering them.
     */
    suspend fun awaitRepeat(key: OperationKey, block: BlockOption, payload: ByteArray, now: Duration) {
        locked {
            val upload = uploads.get(key, now) ?: return@locked
            if (block.offset == upload.body.size.toLong()) upload.repeated = payload
        }
    }

    /** Whether earlier blocks of the upload with [key] are here. */
    suspend fun hasUpload(key: OperationKey, now: Duration): Boolean = lock.withLock { uploads.get(key, now) != null }

    /**
     * Processes one block of a Block1 transfer (RFC 7959 §2.5, Figures 7 and 9). A BERT block (RFC 8323 §6)
     * is a run of 1024-byte blocks starting at its number; it is acknowledged as BERT when [limits] allow
     * BERT, otherwise with SZX 6, which asks the client for plain blocks.
     */
    suspend fun receiveBlock1(
        key: OperationKey,
        request: CoapMessage,
        block: BlockOption,
        now: Duration,
        limits: MessageLimits,
    ): Block1Result {
        var evicted: Endpoint? = null
        val result = locked {
            val payload = request.payload
            val options = request.options
            if (!Blockwise.fills(block, payload.size)) {
                return@locked reject(CoapCode.BAD_REQUEST, "Block1 payload of ${payload.size} bytes does not match ${block.size}")
            }
            options.size1?.let { announced ->
                if (announced > config.maxRequestBodySize) return@locked tooLarge(key)
            }
            // The key holds every option that all blocks of a body share (RFC 9175 §3.3), Content-Format and
            // Request-Tag included, so a block with another Content-Format finds no earlier blocks and
            // is never assembled with them (RFC 7959 §2.3).
            val upload = if (block.number == 0L) {
                // A body of one block is done with this one: it needs no room, but ends an upload it takes the place of.
                Upload(options.ifNoneMatch).also {
                    if (block.more) {
                        evicted = uploads.put(key, it, now)
                        onKept()
                    } else {
                        uploads.remove(key)
                    }
                }
            } else {
                uploads.get(key, now)
                    ?.also { it.isUnderWay = true }
                    ?: return@locked reject(CoapCode.REQUEST_ENTITY_INCOMPLETE, "No earlier blocks of this body")
            }
            val offset = block.offset
            val received = upload.body.size.toLong()
            val repeated = upload.repeated
            if (offset == received && repeated != null && !repeated.contentEquals(payload)) {
                uploads.remove(key)
                return@locked reject(CoapCode.REQUEST_ENTITY_INCOMPLETE, "Block ${block.number} was repeated with another payload")
            }
            when {
                offset == received -> {
                    upload.body.append(payload)
                    upload.repeated = null
                }
                // A block sent again after its response was lost: already have it. With other bytes it is of another body, sent
                // without the Request-Tag it needs (RFC 9175 §3.5.1), and so may be the block that was taken in its place.
                offset < received && block.more && upload.body.hasAt(offset.toInt(), payload) -> Unit
                else -> {
                    uploads.remove(key)
                    return@locked reject(CoapCode.REQUEST_ENTITY_INCOMPLETE, "Block ${block.number} is out of sequence")
                }
            }
            if (upload.body.size > config.maxRequestBodySize) return@locked tooLarge(key)
            // §2.3: the control SZX is the server's preference, at most what the client used.
            val exponent = if (block.isBert && limits.allowsBert && config.maxBlockSize == Blockwise.MAX_BLOCK_SIZE) {
                block.sizeExponent
            } else {
                minOf(block.sizeExponent, preferredExponent())
            }
            val control = BlockOption(block.number, block.more, exponent)
            if (block.more) {
                return@locked Block1Result.Respond(CoapResponse(CoapCode.CONTINUE).withOptions { block1(control) })
            }
            uploads.remove(key)
            val assembled = request.toBuilder().apply {
                this.payload = upload.body.toByteArray()
                options {
                    remove(CoapOptions.BLOCK1.number)
                    remove(CoapOptions.SIZE1.number)
                    // §2.10: only block 0 may carry it, so what a later block says about it counts for nothing.
                    remove(CoapOptions.IF_NONE_MATCH.number)
                    if (upload.hasIfNoneMatch) ifNoneMatch()
                }
            }.build()
            Block1Result.Assembled(assembled, control)
        }
        evicted?.let(onEvicted)
        return result
    }

    private fun preferredExponent(): Int = BlockOption.sizeExponentFor(config.maxBlockSize)

    private fun reject(code: CoapCode, diagnostic: String) = Block1Result.Respond(CoapResponse.error(code, diagnostic))

    /** §2.9.3: 4.13 with Size1 giving the largest acceptable body. */
    private fun tooLarge(key: OperationKey): Block1Result {
        uploads.remove(key)
        val limit = config.maxRequestBodySize.toLong()
        return Block1Result.Respond(CoapResponse.error(CoapCode.REQUEST_ENTITY_TOO_LARGE).withOptions { size1(limit) })
    }

    /**
     * Block [requested] of the representation that a request with [key] for a later block continues (RFC 7959 §2.4),
     * or null when it is no longer kept. A FETCH that leaves out its body continues the only representation it fits,
     * as clients that upload the body with Block1 do for the later blocks of its response.
     */
    suspend fun continued(
        key: OperationKey,
        token: ByteArray,
        requested: BlockOption,
        reserve: Int,
        now: Duration,
        limits: MessageLimits,
    ): CoapResponse? {
        val cached = locked {
            representations.prune(now)
            val continued = if (key.method == CoapCode.FETCH.value) representations.keys.filter { key.mayContinue(it) }.singleOrNull() else null
            (representations.get(key, now) ?: continued?.let { representations.get(it, now) })?.also {
                // One the client has all of makes room first. Were it kept as under way, a client with many of them
                // would lose its newest instead, before it can ask for the second block.
                it.isUnderWay = requested.offset + requested.size < it.response.payloadSize
            }
        } ?: return null
        return cut(token, requested, cached.response, reserve, limits).block
    }

    /**
     * Turns [response] into the block the request asks for (RFC 7959 §2.4): unchanged if it
     * fits one message within [limits] and no block was asked for, else block NUM of the requested or
     * largest fitting size, with an ETag (added if missing) and Size2. To a peer that indicated BERT and
     * asked for no smaller block, the blocks are BERT blocks (RFC 8323 §6). Multi-block representations
     * are cached under [key] so that the following blocks come from the same representation.
     *
     * An error or a 2.03 Valid in answer to a request for a later block is no part of the representation the client is
     * after, so it goes out as it is, or, when it needs blocks itself, from its own first one. 4.02 is for a
     * representation that ends before the block.
     *
     * @param requested the Block2 option of the request, or the block size an observer asked for.
     */
    suspend fun serve(
        key: OperationKey,
        token: ByteArray,
        requested: BlockOption?,
        response: CoapResponse,
        reserve: Int,
        now: Duration,
        limits: MessageLimits,
    ): CoapResponse {
        val isPart = response.isSuccess && response.code != CoapCode.VALID
        val from = if (requested == null || requested.number == 0L || isPart) {
            requested
        } else {
            BlockOption(0, false, requested.sizeExponent).takeIf { response.payloadSize > it.size }
        }
        val cut = cut(token, from, response, reserve, limits)
        cut.representation?.let { whole ->
            locked { representations.put(key, Representation(whole), now).also { onKept() } }?.let(onEvicted)
        }
        return cut.block
    }

    /** One [block] of a response, and the [representation] its other blocks come from, null when there are none. */
    private class Cut(val block: CoapResponse, val representation: CoapResponse? = null)

    private fun cut(token: ByteArray, requested: BlockOption?, response: CoapResponse, reserve: Int, limits: MessageLimits): Cut {
        // RFC 7252 §5.9.1.3: a 2.03 has no payload, so Block2 and Size2 would describe a body that is not there.
        if (response.code == CoapCode.VALID && response.payloadSize == 0) return Cut(response)
        if (requested == null && Blockwise.fits(response.toMessage(token), limits, reserve)) return Cut(response)
        val total = response.payloadSize
        val needsETag = response.options.etags.isEmpty()
        // The largest header a block can have: an ETag of 8 bytes, a 3-byte Block2 and Size2.
        val header = response.withOptions {
            if (needsETag) etag(ByteArray(8))
            block2(BlockOption(BlockOption.MAX_NUMBER, true, 6))
            size2(total.toLong())
        }
        val limit = minOf(config.maxBlockSize, requested?.size ?: Blockwise.MAX_BLOCK_SIZE)
        val bertWanted = config.maxBlockSize == Blockwise.MAX_BLOCK_SIZE && (requested == null || requested.isBert)
        val sizing = (if (bertWanted) Blockwise.bertSizing(limits, header.toMessage(token), reserve) else null)
            ?: Blockwise.fittingBlockSize(limits, header.toMessage(token), reserve, limit)?.let(BlockSizing::of)
            ?: return Cut(CoapResponse.error(CoapCode.INTERNAL_SERVER_ERROR, "Response options do not fit a message"))
        val isMultiBlock = total > sizing.chunk
        val full = if (needsETag && isMultiBlock) {
            // The one place that takes all of the body, and once per representation: the kept one has its ETag.
            val tag = entityTags.of(response.payload, response.contentFormat)
            response.withOptions { etag(tag) }
        } else {
            response
        }
        // A request for a larger block than fits is answered from the same offset in smaller blocks.
        val offset = if (requested == null) 0 else requested.offset / sizing.unit * sizing.unit
        if (offset > 0 && offset >= total) {
            return Cut(CoapResponse.error(CoapCode.BAD_OPTION, "Block ${requested?.number} is beyond the end of the body"))
        }
        val end = minOf(total.toLong(), offset + sizing.length(offset, total)).toInt()
        val options = full.options.toBuilder().apply {
            block2(sizing.option(offset, end < total))
            size2(total.toLong())
        }.build()
        // Later blocks are plain responses: a notification's Observe stays with its first block, and so does the Block1
        // that acknowledges the end of an upload (RFC 7959 §2.3, Figures 10 and 11).
        val representation = if (isMultiBlock) {
            full.withOptions {
                remove(CoapOptions.OBSERVE.number)
                remove(CoapOptions.BLOCK1.number)
            }
        } else {
            null
        }
        return Cut(CoapResponse(full.code, options, full.payloadSlice(offset.toInt(), end)), representation)
    }

    /** Drops the expired transfers; returns when the next one expires, or null when none is left. */
    suspend fun expire(now: Duration): Duration? = locked { listOfNotNull(uploads.prune(now), representations.prune(now)).minOrNull() }

    /** Drops every transfer of [peer], whose endpoint is gone. */
    suspend fun forget(peer: Endpoint) {
        locked {
            uploads.forget(peer)
            representations.forget(peer)
        }
    }
}
