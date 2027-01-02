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
 * A body for a handler that takes it in pieces is not assembled: each block goes to the handler ([RequestBodyStream]), and
 * of the body only the latest one is kept, to know it when it comes again. A response whose body is read from a
 * [dev.kcoap.coap.BodySource] is kept without its bytes, which are read for each block.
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
    private val uploads = TransferCache<Upload>(config.maxConcurrentTransfers, lifetime, ::abandon) { it.isUnderWay }
    private val representations = TransferCache<Representation>(
        config.maxConcurrentTransfers, lifetime, isSpare = ::isSpare,
    ) { it.isUnderWay }

    /**
     * @property hasIfNoneMatch whether block 0 had If-None-Match, which holds for the whole body (RFC 7959 §2.10).
     * @property stream where the blocks go instead of into [body], for a handler that takes them one by one.
     */
    private class Upload(val hasIfNoneMatch: Boolean, val stream: RequestBodyStream? = null) {
        val body = ByteArrayBuilder()

        /** How many bytes of the body came. */
        var received = 0L

        /** The latest block that went to [stream]. */
        var latest: RequestBodyStream.Piece? = null

        /** Whether a block after the first came. */
        var isUnderWay = false

        /** The payload of the next block, when the client was asked to send that block again ([awaitRepeat]). */
        var repeated: ByteArray? = null
    }

    /** The whole [response] whose blocks a client fetches. */
    private class Representation(val response: CoapResponse) {
        /** Whether the client asked for a block after the first, and not yet for the last. */
        var isUnderWay = false

        /** Whether the client asked for the last block. */
        var isRead = false
    }

    /**
     * Whether the client of a representation has all of it, or can ask for it again: that of a GET or FETCH, and so of a
     * notification. The answer to another method it would only get by having the effect twice (RFC 7252 §5.1).
     */
    private fun isSpare(key: OperationKey, representation: Representation): Boolean =
        representation.isRead || key.method == CoapCode.GET.value || key.method == CoapCode.FETCH.value

    sealed interface Block1Result {
        /** Answer this block with [response]: 2.31 Continue or an error. */
        class Respond(val response: CoapResponse) : Block1Result

        /** The last block arrived: [request] carries the whole body; [control] goes into the final response. */
        class Assembled(val request: CoapMessage, val control: BlockOption) : Block1Result

        /**
         * The block went to the handler as [piece] of [stream]. [request] is the block's, without its payload and block
         * options; [control] goes into the answer to it.
         */
        class Streamed(
            val stream: RequestBodyStream,
            val piece: RequestBodyStream.Piece,
            val request: CoapMessage,
            val control: BlockOption,
        ) : Block1Result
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
            if (block.offset == upload.received) upload.repeated = payload
        }
    }

    /** Whether earlier blocks of the upload with [key] are here. */
    suspend fun hasUpload(key: OperationKey, now: Duration): Boolean = lock.withLock { uploads.get(key, now) != null }

    /**
     * Processes one block of a Block1 transfer (RFC 7959 §2.5, Figures 7 and 9). A BERT block (RFC 8323 §6)
     * is a run of 1024-byte blocks starting at its number; it is acknowledged as BERT when [limits] allow
     * BERT, otherwise with SZX 6, which asks the client for plain blocks.
     *
     * With [streaming] the blocks go to a handler as they come. A body of one block is assembled all the same.
     */
    suspend fun receiveBlock1(
        key: OperationKey,
        request: CoapMessage,
        block: BlockOption,
        now: Duration,
        limits: MessageLimits,
        streaming: RequestBodyStream.Streaming? = null,
    ): Block1Result {
        val maxSize = streaming?.maxSize ?: config.maxRequestBodySize.toLong()
        var evicted: Endpoint? = null
        val result = locked {
            val payload = request.payload
            val options = request.options
            if (!Blockwise.fills(block, payload.size)) {
                return@locked reject(CoapCode.BAD_REQUEST, "Block1 payload of ${payload.size} bytes does not match ${block.size}")
            }
            options.size1?.let { announced ->
                if (announced > maxSize) return@locked tooLarge(key, maxSize)
            }
            // The key holds every option that all blocks of a body share (RFC 9175 §3.3), Content-Format and
            // Request-Tag included, so a block with another Content-Format finds no earlier blocks and
            // is never assembled with them (RFC 7959 §2.3).
            val upload = if (block.number == 0L) {
                if (block.more) {
                    val stream = streaming?.begin?.invoke(opening(request))
                    Upload(options.ifNoneMatch, stream).also {
                        evicted = uploads.put(key, it, now)
                        onKept()
                    }
                } else {
                    // A body of one block is done with this one: it needs no room, but ends an upload it takes the place of.
                    drop(key, "The client began again")
                    Upload(options.ifNoneMatch)
                }
            } else {
                uploads.get(key, now)
                    ?.also { it.isUnderWay = true }
                    ?: return@locked reject(CoapCode.REQUEST_ENTITY_INCOMPLETE, "No earlier blocks of this body")
            }
            val offset = block.offset
            val received = upload.received
            val repeated = upload.repeated
            if (offset == received && repeated != null && !repeated.contentEquals(payload)) {
                return@locked incomplete(key, "Block ${block.number} was repeated with another payload")
            }
            when {
                offset == received -> {
                    upload.received += payload.size
                    when (upload.stream) {
                        null -> upload.body.append(payload)
                        else -> upload.latest = upload.stream.offer(payload)
                    }
                    upload.repeated = null
                }
                // A block sent again after its response was lost: already have it. With other bytes it is of another body, sent
                // without the Request-Tag it needs (RFC 9175 §3.5.1), and so may be the block that was taken in its place.
                offset < received && block.more && has(upload, offset, payload) -> Unit
                else -> return@locked incomplete(key, "Block ${block.number} is out of sequence")
            }
            if (upload.received > maxSize) return@locked tooLarge(key, maxSize)
            // §2.3: the control SZX is the server's preference, at most what the client used.
            val exponent = if (block.isBert && limits.allowsBert && config.maxBlockSize == Blockwise.MAX_BLOCK_SIZE) {
                block.sizeExponent
            } else {
                minOf(block.sizeExponent, preferredExponent())
            }
            val control = BlockOption(block.number, block.more, exponent)
            val stream = upload.stream
            if (stream != null) {
                if (!block.more) {
                    uploads.remove(key)
                    stream.end()
                }
                val piece = checkNotNull(upload.latest) { "A stream has the block that was taken" }
                return@locked Block1Result.Streamed(stream, piece, bare(request, upload.hasIfNoneMatch), control)
            }
            if (block.more) return@locked Block1Result.Respond(goOn(control))
            uploads.remove(key)
            val whole = upload.body.toByteArray()
            val assembled = bare(request, upload.hasIfNoneMatch).toBuilder().apply { this.payload = whole }.build()
            Block1Result.Assembled(assembled, control)
        }
        evicted?.let(onEvicted)
        return result
    }

    /** 2.31 Continue for the block that [control] names. */
    fun goOn(control: BlockOption): CoapResponse = CoapResponse(CoapCode.CONTINUE).withOptions { block1(control) }

    /** [request] without its payload and what describes the block; If-None-Match is that of the whole body. */
    private fun bare(request: CoapMessage, hasIfNoneMatch: Boolean): CoapMessage = request.toBuilder().apply {
        payload = ByteArray(0)
        options {
            remove(CoapOptions.BLOCK1.number)
            remove(CoapOptions.SIZE1.number)
            // §2.10: only block 0 may carry it, so what a later block says about it counts for nothing.
            remove(CoapOptions.IF_NONE_MATCH.number)
            if (hasIfNoneMatch) ifNoneMatch()
        }
    }.build()

    /** [request], that of the first block, as the handler of a [Streaming] gets it. */
    private fun opening(request: CoapMessage): CoapMessage {
        val announced = request.options.size1
        val bare = bare(request, request.options.ifNoneMatch)
        return if (announced == null) bare else bare.toBuilder().options { size1(announced) }.build()
    }

    /** Whether [payload] at [offset] is a block of [upload] that came before, as far as that is known. */
    private fun has(upload: Upload, offset: Long, payload: ByteArray): Boolean {
        if (upload.stream == null) return upload.body.hasAt(offset.toInt(), payload)
        return offset + payload.size == upload.received && upload.latest?.bytes?.contentEquals(payload) == true
    }

    /** The handler answered the upload with [key] to [stream] before its end, so it gets no more blocks. */
    suspend fun end(key: OperationKey, stream: RequestBodyStream, now: Duration) {
        locked { if (uploads.get(key, now)?.stream === stream) uploads.remove(key) }
    }

    /** Under [lock]: the upload with [key] ends here, if there is one. */
    private fun drop(key: OperationKey, reason: String) {
        uploads.remove(key)?.let { abandon(it, reason) }
    }

    private fun abandon(upload: Upload, reason: String) {
        upload.stream?.abandon("The upload did not reach its end. $reason")
    }

    private fun incomplete(key: OperationKey, diagnostic: String): Block1Result {
        drop(key, diagnostic)
        return reject(CoapCode.REQUEST_ENTITY_INCOMPLETE, diagnostic)
    }

    private fun preferredExponent(): Int = BlockOption.sizeExponentFor(config.maxBlockSize)

    private fun reject(code: CoapCode, diagnostic: String) = Block1Result.Respond(CoapResponse.error(code, diagnostic))

    /** §2.9.3: 4.13 with Size1 giving the largest acceptable body. */
    private fun tooLarge(key: OperationKey, limit: Long): Block1Result {
        drop(key, "It is larger than $limit bytes")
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
                it.isRead = !it.isUnderWay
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

    private suspend fun cut(
        token: ByteArray,
        requested: BlockOption?,
        response: CoapResponse,
        reserve: Int,
        limits: MessageLimits,
    ): Cut {
        // RFC 7252 §5.9.1.3: a 2.03 has no payload, so Block2 and Size2 would describe a body that is not there.
        if (response.code == CoapCode.VALID && response.payloadSize == 0) return Cut(response)
        // One that is read from a source is larger than a block, and read block by block, however large messages may be.
        if (requested == null && response.source == null && Blockwise.fits(response.toMessage(token), limits, reserve)) {
            return Cut(response)
        }
        val total = response.payloadSize
        val needsETag = response.options.etags.isEmpty()
        // The largest header a block can have: an ETag of 8 bytes, a 3-byte Block2 and Size2.
        val header = CoapResponse(response.code, response.options).withOptions {
            if (needsETag) etag(ByteArray(8))
            block2(BlockOption(BlockOption.MAX_NUMBER, true, 6))
            size2(total.toLong())
        }
        val limit = minOf(config.maxBlockSize, requested?.size ?: Blockwise.MAX_BLOCK_SIZE)
        val bertWanted = config.maxBlockSize == Blockwise.MAX_BLOCK_SIZE && (requested == null || requested.isBert)
        val sizing = (if (bertWanted) Blockwise.bertSizing(limits, header.toMessage(token), reserve) else null)
            ?: Blockwise.fittingBlockSize(limits, header.toMessage(token), reserve, limit)?.let(BlockSizing::of)
            ?: return Cut(CoapResponse.error(CoapCode.INTERNAL_SERVER_ERROR, "Response options do not fit a message"))
        if (total > (BlockOption.MAX_NUMBER + 1) * sizing.unit) {
            // Told at once, and not after the 2^20 blocks that there are numbers for.
            val what = "A body of $total bytes needs more than 2^20 blocks of ${sizing.unit} bytes"
            return Cut(CoapResponse.error(CoapCode.INTERNAL_SERVER_ERROR, what))
        }
        val isMultiBlock = total > sizing.chunk
        val full = if (needsETag && isMultiBlock) {
            // The one place that takes all of the body, and once per representation: the kept one has its ETag, as has one
            // that is read from a source.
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
        val end = minOf(total.toLong(), offset + sizing.length(offset, total.toLong())).toInt()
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
