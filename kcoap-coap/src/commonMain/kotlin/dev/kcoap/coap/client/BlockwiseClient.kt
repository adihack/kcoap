package dev.kcoap.coap.client

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.BodySource
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.asBodySource
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.stack.BlockSizing
import dev.kcoap.coap.stack.Blockwise
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.MessageLimits
import dev.kcoap.coap.stack.OperationKey
import dev.kcoap.common.ByteArrayBuilder
import dev.kcoap.common.toHex
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.withContext

/**
 * The client side of RFC 7959: uploads large request bodies in Block1 blocks and downloads large
 * response bodies in Block2 blocks, each block one exchange of its own (above message security, so each
 * block is protected separately, RFC 8613 §4.1.3.4.1).
 */
internal class BlockwiseClient(private val client: CoapClient) {
    private val config = client.config

    /**
     * Sends [request] (code, options, payload) and returns the whole response. Its body is [body] instead of the payload
     * if that is not null, which is larger than a block.
     */
    suspend fun send(
        peer: Endpoint,
        request: CoapMessage,
        confirmable: Boolean,
        body: BodySource? = null,
    ): CoapResponse {
        val response = begin(peer, request, confirmable, body)?.let { answer(peer, it, confirmable) }
        return checkNotNull(response) { "No response was wanted" }
    }

    /**
     * Like [send], but for a [request] that [wants no response][wantsNoResponse] null, once its last block arrived or
     * went out, or what the server answered all the same, as it came.
     */
    suspend fun sendOrNull(peer: Endpoint, request: CoapMessage, confirmable: Boolean): CoapResponse? =
        begin(peer, request, confirmable)?.let { answer(peer, it, confirmable) }

    /**
     * Sends [request], and has [receive] take the body of the response in pieces. [call] is the one that its exchanges belong
     * to, null without message security.
     */
    suspend fun <R> download(
        peer: Endpoint,
        request: CoapMessage,
        confirmable: Boolean,
        call: ProtectedCall?,
        receive: suspend (StreamedResponse) -> R,
    ): R {
        val begun = when (call) {
            null -> begin(peer, request, confirmable)
            else -> withContext(call) { begin(peer, request, confirmable) }
        }
        return receive(peer, checkNotNull(begun) { "No response was wanted" }, confirmable, call, receive)
    }

    /** Has [receive] take the response that has [begun], its body in pieces. */
    suspend fun <R> receive(
        peer: Endpoint,
        begun: Begun,
        confirmable: Boolean,
        call: ProtectedCall?,
        receive: suspend (StreamedResponse) -> R,
    ): R {
        val first = begun.first
        val isPart = asksForLaterBlock(begun.request)
        val size = first.options.size2 ?: first.payloadSize.toLong().takeIf { first.options.block2?.more != true }
        val options = if (isPart) first.options else StreamedResponse.withoutBlockOptions(first.options)
        val reader = BlockReader(client, peer, begun.request, first, confirmable, call)
        val response = StreamedResponse(first.code, options, size, config.maxResponseBodySize, reader)
        try {
            return receive(response)
        } finally {
            response.close()
        }
    }

    /**
     * What came back for a request that is sent whole: [first], the response or its first block, and the [request] that asks
     * for the others. Not [isWhole] when that leaves out a body that was uploaded in blocks, and [isFinal] when the
     * server ended the upload of one early, whose answer is no part of a larger body.
     */
    class Begun(val request: CoapMessage, val first: CoapMessage, val isWhole: Boolean, val isFinal: Boolean = false)

    /** The payload, which is copied, so only for a request that goes in blocks. */
    private fun CoapMessage.body(): BodySource = payload.asBodySource()

    /** Sends [request] with its whole body, or [body] in its place; null when nothing came to one that wants no response. */
    private suspend fun begin(
        peer: Endpoint,
        request: CoapMessage,
        confirmable: Boolean,
        body: BodySource? = null,
    ): Begun? {
        if (body != null) {
            val blockSize = config.preferredBlockSize
            return upload(peer, request, body, confirmable, blockSize, client.limits(peer), CarriedEcho())
        }
        val reserve = client.securityReserve
        val limits = client.limits(peer)
        // §2.4 early negotiation: propose the configured block size for the response, unless the application has its own.
        val early = config.preferredBlockSize?.takeIf { request.payloadSize == 0 && CoapOptions.BLOCK2.number !in request.options }
        val single = if (early != null) {
            request.toBuilder().options { block2(Blockwise.block(0, false, early)) }.build()
        } else {
            request
        }
        val preferred = config.preferredBlockSize
        val needsBlock1 = request.payloadSize > 0 &&
            (!Blockwise.fits(Blockwise.withLongestToken(single), limits, reserve) || request.payloadSize > (preferred ?: Int.MAX_VALUE))
        val echo = CarriedEcho()
        if (!needsBlock1) {
            val response = try {
                client.exchangeOrNull(peer, single, confirmable, carried = echo) ?: return null
            } catch (e: CoapException) {
                if (!leavesNoRoom(e, echo, room = 0) || request.payloadSize <= Blockwise.MIN_BLOCK_SIZE) throw e
                return upload(peer, request, request.body(), confirmable, config.preferredBlockSize, limits, echo)
            }
            // RFC 7959 §2.9.3: 4.13 to a request without Block1 is a hint to try Block1.
            if (response.code == CoapCode.REQUEST_ENTITY_TOO_LARGE && request.payloadSize > Blockwise.MIN_BLOCK_SIZE) {
                return upload(peer, request, request.body(), confirmable, response.options.block1?.size, limits, echo)
            }
            return Begun(single, response, isWhole = true)
        }
        return upload(peer, request, request.body(), confirmable, config.preferredBlockSize, limits, echo)
    }

    /**
     * Whether a request failed with [failure] because the value the server asked for, in [echo], made it too large for a
     * message that had room for a value of [room] bytes. The server processed nothing yet (RFC 9175 §2.3), so the request
     * may go again, in smaller blocks.
     */
    private fun leavesNoRoom(failure: CoapException, echo: CarriedEcho, room: Int): Boolean =
        failure.reason == CoapException.Reason.MESSAGE_TOO_LARGE && echo.size > room

    /**
     * RFC 7959 §2.5: the [body] of [request] in Block1 blocks, in order, adapting to the server's preferred size. To a
     * peer that indicated BERT, without a configured or [preferredSize], the blocks are BERT blocks of as
     * many kibibytes as its Max-Message-Size takes (RFC 8323 §6). Not those that message security protects on their way
     * through a proxy: they get to the server as they are, and only the proxy is known to take BERT.
     *
     * Where the resource asks for fresh requests every block has to be one (RFC 9175 §2.3), so all carry the value of
     * [echo]. A block that has no room for it makes the upload start over with smaller ones.
     */
    private suspend fun upload(
        peer: Endpoint,
        request: CoapMessage,
        body: BodySource,
        confirmable: Boolean,
        preferredSize: Int?,
        limits: MessageLimits,
        echo: CarriedEcho,
    ): Begun? {
        if (client.config.security != null && !client.endpoint.capabilities(peer).isOrdered) {
            client.endpoint.requestTags.sendsReplayableBlocks(OperationKey.ofUpload(peer, request))
        }
        val base = request.toBuilder().apply { payload = ByteArray(0) }.build()
        val reserve = client.securityReserve
        val options = request.options
        val isForProxy = CoapOptions.PROXY_SCHEME.number in options || CoapOptions.PROXY_URI.number in options
        val allowsBert = client.config.security == null || !isForProxy
        // What the server names holds for the whole upload, also when that starts over with a value.
        var agreedSize = preferredSize
        var echoRoom = 0
        fun sizingWithEcho(): BlockSizing {
            echoRoom = echo.size
            val header = Blockwise.withLongestToken(base).toBuilder().options {
                block1(BlockOption(BlockOption.MAX_NUMBER, true, 6))
                size1(body.size)
                echo.echo?.let { echo(it.value) }
            }.build()
            val bert = if (agreedSize == null && allowsBert) Blockwise.bertSizing(limits, header, reserve) else null
            return bert ?: Blockwise.fittingBlockSize(limits, header, reserve, agreedSize ?: Blockwise.MAX_BLOCK_SIZE)
                ?.let(BlockSizing::of)
                ?: throw CoapException("Request options leave no room for a block", CoapException.Reason.MESSAGE_TOO_LARGE)
        }
        var sizing = sizingWithEcho()
        // §2.10: If-None-Match MUST NOT be used with a later block. The server applies the first block's to the body.
        val later = base.toBuilder().options { remove(CoapOptions.IF_NONE_MATCH.number) }.build()
        // RFC 7967 §2.1: 2 suppresses every 2.xx, the 2.31 the upload waits for included, so only the last block says it.
        val silencesContinue = (request.options.noResponse ?: 0) and NO_SUCCESS != 0
        var offset = 0L
        var restarted = false
        var isSentAgain = false
        var isBegunAgain = false
        var isApplied = false
        while (true) {
            Blockwise.checkNumbered(body.size, sizing.unit)
            val end = minOf(body.size, offset + sizing.length(offset, body.size))
            val more = end < body.size
            val option = sizing.option(offset, more)
            val bytes = body.readForRequest(offset, (end - offset).toInt())
            val block = (if (offset == 0L) base else later).toBuilder().apply {
                payload = bytes
                options {
                    block1(option)
                    if (offset == 0L) size1(body.size)
                    if (more && silencesContinue) remove(CoapOptions.NO_RESPONSE.number)
                    val preferred = config.preferredBlockSize
                    if (!more && preferred != null && CoapOptions.BLOCK2.number !in request.options) {
                        block2(Blockwise.block(0, false, preferred))
                    }
                }
            }.build()
            val carried = echo.echo
            val response = try {
                client.exchangeOrNull(peer, block, confirmable, carried = echo) ?: return null
            } catch (e: CoapException) {
                // Without its last block the server processed nothing, unless it applies each one by itself, and with
                // it a request that may run twice.
                val isUnprocessed = !isApplied && (more || e.isContextGone)
                val isSafe = isUnprocessed || request.code in REPEATABLE
                val beginsAgain = isSafe && !isBegunAgain && beginsAgainAfter(e)
                if (!beginsAgain && !leavesNoRoom(e, echo, echoRoom)) throw e
                if (beginsAgain) {
                    isBegunAgain = true
                    // The value was for the old context, and the server asks for another one.
                    isSentAgain = false
                }
                sizing = sizingWithEcho()
                offset = 0L
                continue
            }
            val control = response.options.block1
            if (response.code == CoapCode.REQUEST_ENTITY_TOO_LARGE && control != null && !control.isBert &&
                control.size < sizing.chunk && !restarted
            ) {
                // §2.9.3: 4.13 with a smaller SZX is a hint to start over with that size.
                sizing = BlockSizing.of(control.size)
                agreedSize = control.size
                offset = 0L
                restarted = true
                continue
            }
            // A value that nobody asked for may have come from another request meanwhile.
            val wasAsked = echo.echo.let { it != null && it !== carried && !it.isOptional }
            if (response.code == CoapCode.REQUEST_ENTITY_INCOMPLETE && offset > 0 && wasAsked && !isSentAgain) {
                // The server asked for an Echo value and got this block again with it, but no longer has those before
                // it: a resource that asks itself, such as an EDHOC resource, does so once it had the whole body.
                // Neither its 4.01 nor this 4.08 processed anything, so all blocks go again, each with the value.
                sizing = sizingWithEcho()
                offset = 0L
                isSentAgain = true
                continue
            }
            if (!more) return Begun(later, response, isWhole = false)
            val continues = response.code == CoapCode.CONTINUE || (response.code.isSuccess && control?.more == false)
            if (!continues) return Begun(later, response, isWhole = false, isFinal = true)
            // §2.3: a final answer to this block alone, which the server does not keep for the others.
            if (response.code != CoapCode.CONTINUE) isApplied = true
            // §2.3: use the server's preferred size from now on; the block number scales with it. A plain
            // SZX in answer to BERT blocks asks for plain blocks (RFC 8323 §6).
            if (control != null && !control.isBert && control.size < sizing.chunk) {
                sizing = BlockSizing.of(control.size)
                agreedSize = control.size
            }
            offset = end
        }
    }

    /** Whether the call this runs in begins again in a new security context after [failure] ([ProtectedCall]). */
    private suspend fun beginsAgainAfter(failure: CoapException): Boolean =
        currentCoroutineContext()[ProtectedCall]?.beginsAgainAfter(failure) == true

    /** The whole response that has [begun]; nobody waits for the rest of one that was not wanted. */
    private suspend fun answer(peer: Endpoint, begun: Begun, confirmable: Boolean): CoapResponse =
        if (begun.isFinal || begun.request.options.wantsNoResponse) {
            CoapResponse.from(begun.first)
        } else {
            complete(peer, begun.request, begun.first, confirmable, isWhole = begun.isWhole)
        }

    /** What came of the attempts at a body whose blocks are fetched one by one. */
    sealed interface Body {
        class Whole(val response: CoapResponse) : Body

        /** Its representation did not last until its last block, for [reason]; a newer one may do better. */
        class Gone(val reason: String) : Body
    }

    /**
     * Completes a response that may be the first block of a Block2 transfer (RFC 7959 §2.4): fetches the
     * remaining blocks with the same request options and checks that their ETags match. [request] is the
     * request whose options the follow-ups repeat, without Block1 and payload for those after a Block1
     * upload (§2.7).
     *
     * A representation that is gone midway, since a block has another ETag or the server refuses it, as it does one
     * beyond the end of a body that got shorter, makes a GET or FETCH start over, [MAX_RESTARTS] times at most. Any
     * other error to a later block of theirs is what the resource answers now, and so the response. Not one whose body
     * was uploaded in blocks, so that [request] is not [isWhole]: without the body, it would ask for something else
     * (RFC 8132 §2).
     *
     * A GET starts over with a Request-Tag of its own. GETs at the same time share the representation the server keeps for
     * them, so when the resource changes with every read, each of them ends the downloads of the others. From then on this
     * one has a representation to itself (RFC 7959 §2.4, RFC 9175 §3.5.2).
     *
     * A [request] whose own Block2 option names a later block wants that one alone (§2.4): it gets the response as it
     * came, with the Block2 and Size2 that say which part of the body it is.
     *
     * [security] protects the requests for the other blocks: for a notification it is that of its registration
     * ([CoapClient.securityOf]).
     *
     * @throws CoapException with [CoapException.Reason.BLOCKWISE_FAILED] when no representation lasts, the
     *   body is larger than [CoapClientConfig.maxResponseBodySize], or a block breaks RFC 7959: every follow-up is
     *   then sure to bring the body forward, so a peer cannot keep the client asking.
     */
    suspend fun complete(
        peer: Endpoint,
        request: CoapMessage,
        first: CoapMessage,
        confirmable: Boolean,
        security: ClientMessageSecurity? = client.config.security,
        isWhole: Boolean = true,
    ): CoapResponse =
        when (val body = fetch(peer, request, first, confirmable, security, isWhole)) {
            is Body.Whole -> body.response
            is Body.Gone -> throw failed(body.reason)
        }

    /** Like [complete], but says so when no representation lasted, which does not mean that the next one will not. */
    suspend fun fetch(
        peer: Endpoint,
        request: CoapMessage,
        first: CoapMessage,
        confirmable: Boolean,
        security: ClientMessageSecurity? = client.config.security,
        isWhole: Boolean = true,
    ): Body {
        if (asksForLaterBlock(request)) return Body.Whole(CoapResponse.from(first))
        // What is protected already was so by the client of a proxy. The server takes it once: again it is a replay.
        val isRepeatable = CoapOptions.OSCORE.number !in request.options
        val canRestart = isRepeatable && isWhole && (request.code == CoapCode.GET || request.code == CoapCode.FETCH)
        var asked = request
        var restarts = 0
        var head = first
        while (true) {
            val block = head.options.block2 ?: return Body.Whole(withoutBlockOptions(head, head.payload))
            // Without the blocks before it, a later one would pass for the whole body.
            if (block.number != 0L) throw failed("The body starts with block ${block.number}")
            if (!block.more) return Body.Whole(withoutBlockOptions(head, head.payload))
            val body = download(peer, asked, head, block, confirmable, security, canRestart)
            if (body is Body.Whole || !canRestart || restarts++ >= MAX_RESTARTS) return body
            // A FETCH that needs a tag has one (CoapClient.send).
            if (request.code == CoapCode.GET) {
                val tag = client.endpoint.requestTags.fresh()
                asked = request.toBuilder().options { requestTag(tag) }.build()
            }
            val again = followUp(asked, BlockOption(0, false, block.sizeExponent))
            head = client.exchange(peer, again, confirmable, security = security)
        }
    }

    /**
     * The whole body that starts with [head], its block [first], or that its representation is gone. Each follow-up asks
     * for the next block in the size of the last one; after a BERT block that is BERT again, at the block number the
     * payload so far reaches in 1024-byte units (RFC 8323 §6).
     */
    private suspend fun download(
        peer: Endpoint,
        request: CoapMessage,
        head: CoapMessage,
        first: BlockOption,
        confirmable: Boolean,
        security: ClientMessageSecurity?,
        canRestart: Boolean,
    ): Body {
        checkBlock(first, head)
        val announced = head.options.size2
        if (announced != null && announced > config.maxResponseBodySize) throw tooLarge(announced)
        val etag = head.options.etags.firstOrNull()?.toHex()
        val body = ByteArrayBuilder(maxOf(head.payloadSize, (announced ?: 0).toInt()))
        body.append(head.payload)
        var last = first
        while (true) {
            // At least one byte more follows.
            Blockwise.checkNumbered(body.size + 1L, last.size)
            val next = BlockOption(body.size.toLong() / last.size, false, last.sizeExponent)
            val response = try {
                client.exchange(peer, followUp(request, next), confirmable, security = security)
            } catch (e: CoapException) {
                if (!canRestart || !beginsAgainAfter(e)) throw e
                return Body.Gone("The security context was replaced during a Block2 transfer")
            }
            // An error too large for one message comes in blocks as well, each with its code.
            if (!response.code.isSuccess && response.code != head.code) return refused(request, response)
            // The request names an ETag, and the resource is back at that representation: block 0 will say so too.
            if (response.code == CoapCode.VALID) return Body.Gone("The representation became the one the request names")
            val block = response.options.block2 ?: throw failed("A follow-up response lacks Block2")
            if (response.options.etags.firstOrNull()?.toHex() != etag) return Body.Gone("The representation changed during a Block2 transfer")
            if (block.offset != body.size.toLong()) throw failed("Block ${block.number} does not continue at ${body.size}")
            checkBlock(block, response)
            body.append(response.payload)
            if (body.size > config.maxResponseBodySize) throw tooLarge(body.size.toLong())
            if (!block.more) return Body.Whole(withoutBlockOptions(head, body.toByteArray()))
            last = block
        }
    }

    /**
     * What [response], an error to a [request] for a later block, makes of the body. 4.00, 4.02 and 4.08 are about that
     * block, which the representation no longer has, so the next one may do. Any other is what a GET or FETCH gets from
     * the resource now, and is not asked for again at once: with a 4.29 or 5.03, Max-Age says when (RFC 8516, RFC 7252
     * §5.9.3.4). For another method it is not the answer to what the request did.
     */
    private fun refused(request: CoapMessage, response: CoapMessage): Body {
        val isAnswer = request.code == CoapCode.GET || request.code == CoapCode.FETCH
        val isWhole = response.options.block2?.more != true
        if (isAnswer && isWhole && response.code !in ABOUT_THE_BLOCK) return Body.Whole(withoutBlockOptions(response, response.payload))
        return Body.Gone("Block2 transfer failed with ${response.code}")
    }

    /** Whether [request] asks for a block after the first. A Block2 option too long to be read is the server's to refuse. */
    fun asksForLaterBlock(request: CoapMessage): Boolean {
        val isReadable = request.options.first(CoapOptions.BLOCK2.number)?.isWellFormed == true
        return isReadable && (request.options.block2?.number ?: 0) > 0
    }

    /** An empty block with more to follow would have the client ask for the same block for ever ([Blockwise.fills]). */
    fun checkBlock(block: BlockOption, response: CoapMessage) {
        if (Blockwise.fills(block, response.payloadSize)) return
        throw failed("Block ${block.number} of ${block.size} bytes, which more follow, has ${response.payloadSize}")
    }

    /** The request for the block that [control] names of the response to [request]. */
    fun followUp(request: CoapMessage, control: BlockOption): CoapMessage = request.toBuilder().apply {
        // §2.4: further requests repeat the options with the Block2 control option (M = 0).
        // The body of a FETCH, or of a GET, says what is read. A server that keeps nothing needs it for each block.
        val readsWithBody = request.code == CoapCode.FETCH || request.code == CoapCode.GET
        payload = if (readsWithBody) request.payload else ByteArray(0)
        options {
            remove(CoapOptions.BLOCK1.number)
            remove(CoapOptions.SIZE1.number)
            remove(CoapOptions.OBSERVE.number)
            // Whoever asks for a block wants its answer, an error as well (RFC 7967 §2.1).
            remove(CoapOptions.NO_RESPONSE.number)
            block2(control)
        }
    }.build()

    private fun withoutBlockOptions(response: CoapMessage, body: ByteArray): CoapResponse {
        val options = response.options.toBuilder().apply {
            remove(CoapOptions.BLOCK2.number)
            remove(CoapOptions.SIZE2.number)
        }.build()
        return CoapResponse(response.code, options, body)
    }

    private fun tooLarge(size: Long) = failed("Response body of $size bytes exceeds ${config.maxResponseBodySize}")

    /** The failure of a transfer, for the reason [message] gives. */
    fun failed(message: String) = CoapException(message, CoapException.Reason.BLOCKWISE_FAILED)

    private companion object {
        const val MAX_RESTARTS = 2

        /** Methods with a body that a handler may get twice (RFC 7252 §5.1, RFC 8132 §2, §3). */
        val REPEATABLE = setOf(CoapCode.PUT, CoapCode.FETCH, CoapCode.IPATCH)

        /** How servers refuse a block beyond the end of a body, or of a body they no longer have. */
        val ABOUT_THE_BLOCK = setOf(CoapCode.BAD_REQUEST, CoapCode.BAD_OPTION, CoapCode.REQUEST_ENTITY_INCOMPLETE)

        /** The bit of No-Response that asks for no 2.xx response (RFC 7967 §2.1). */
        const val NO_SUCCESS = 0x02
    }
}
