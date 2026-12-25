package dev.kcoap.coap.server

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.stack.Blockwise
import dev.kcoap.coap.stack.InboundRequest
import dev.kcoap.coap.stack.MessageLimits
import dev.kcoap.coap.stack.OperationKey
import dev.kcoap.coap.stack.ResponseFraming
import dev.kcoap.common.ByteArrayBuilder
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.Volatile
import kotlin.time.Duration
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * The Outer Block options of OSCORE requests (RFC 8613 §4.1.3.4.2, §8.2.1; ADR 0022): a proxy that has no security
 * context may cut a protected message into Block1 blocks, or ask for the protected response in Block2 blocks. This puts
 * the request together before message security sees it, so EDHOC + OSCORE looks for message_3 in the whole payload
 * (RFC 9668 §3.3.2 step 0), and cuts the response after message security made it.
 *
 * **Nothing here is authenticated.** Anyone can send blocks, also from a forged address, so what they can cause is bounded:
 * - by size: a message gets no larger than [maxSize], MAX_UNFRAGMENTED_SIZE, and takes memory for the bytes that came
 *   for it, not for what Size1 announces;
 * - by number and time: [CoapServerConfig.maxConcurrentTransfers] messages, each for EXCHANGE_LIFETIME after its last
 *   block, by the rules of [TransferCache]. They are counted apart from the transfers of verified clients, so a flood
 *   without a key ends none of those.
 *
 * **No mix-up.** All protected requests to a server look alike to a proxy. Blocks belong together when the sender and
 * every option of the cache key agree, and the OSCORE option is one (RFC 8613 §2): it holds the client's Sender ID and
 * the Partial IV, which no two requests of one context share. So the blocks of two requests never get into one message,
 * with or without the Request-Tag the RFC suggests. If somebody forges a block all the same, the message does not decrypt.
 *
 * **What the answers tell.** 2.31, 4.08 and 4.13 go out without protection and before anything looks at the context, so they
 * are the same for a known and an unknown Sender ID, and say nothing about the blocks of another sender. Nor can a
 * response be fetched by anyone but the sender of its request, and it is ciphertext.
 */
internal class OuterBlocks(
    private val config: CoapServerConfig,
    private val maxSize: Int,
    lifetime: Duration,
    entityTags: EntityTags,
    /** Time for a response that goes out long after its request came. */
    private val now: () -> Duration,
    /** Told that something was kept, so that somebody calls [expire] in time; called under a lock. */
    private val onKept: () -> Unit,
    /** Told of each transfer dropped for a new one, with the peer that lost it; called without the lock. */
    private val onEvicted: (Endpoint) -> Unit,
) {
    private val lock = Mutex()
    private val uploads = TransferCache<Upload>(config.maxConcurrentTransfers, lifetime) { it.isUnderWay }

    /** Only for its Block2 side: protected responses kept for their later blocks. */
    private val responses = BlockwiseServer(config, lifetime, entityTags, onKept, onEvicted)

    /** The messages being put together, for [CoapServer.stats]: written under [lock], read without it. */
    @Volatile
    var uploadCount: Int = 0
        private set

    val responseCount: Int get() = responses.representationCount

    private class Upload(val firstBlock: ByteArray) {
        val body = ByteArrayBuilder()
        var isUnderWay = false
    }

    private sealed interface Block1Result {
        class Answer(val response: CoapResponse) : Block1Result

        class Whole(val message: CoapMessage, val control: BlockOption) : Block1Result
    }

    /**
     * Processes the Outer Block options of [inbound], which must be readable. Returns the answer to a request that ends
     * here, or null when [inbound] now holds the whole protected message and message security comes next.
     */
    suspend fun receive(inbound: InboundRequest): CoapResponse? {
        val message = inbound.message
        val block1 = message.options.block1
        val block2 = message.options.block2
        val limits = inbound.link.limits
        if (!limits.isReliable && (block1?.isBert == true || block2?.isBert == true)) {
            // RFC 7959 §2.2: SZX 7 is reserved and MUST lead to 4.00; it is BERT on RFC 8323 transports only.
            return refusal(CoapCode.BAD_REQUEST, "Block size exponent 7 is reserved")
        }
        val key = OperationKey.of(inbound.peer, identity = null, message)
        if (block1 == null) {
            if (block2 != null && block2.number > 0) {
                // Message security would take it for a replay: it has the Partial IV of the request it continues.
                return responses.continued(key, message.token, block2, reserve = 0, now(), limits)
                    ?: refusal(CoapCode.REQUEST_ENTITY_INCOMPLETE, "No response to continue")
            }
            inbound.frameResponses(message, Framing(key, null, block2, limits))
            return null
        }
        return when (val result = receiveBlock1(key, message, block1, limits)) {
            is Block1Result.Answer -> result.response
            is Block1Result.Whole -> {
                inbound.frameResponses(result.message, Framing(key, result.control, block2, limits))
                null
            }
        }
    }

    /** RFC 7959 §2.5 for a message that is of no use before its last block. */
    private suspend fun receiveBlock1(
        key: OperationKey,
        message: CoapMessage,
        block: BlockOption,
        limits: MessageLimits,
    ): Block1Result {
        val payload = message.payload
        if (!Blockwise.fills(block, payload.size)) {
            return answer(CoapCode.BAD_REQUEST, "Block1 payload of ${payload.size} bytes does not match ${block.size}")
        }
        // §2.3: the control SZX is the server's preference, at most what the sender used.
        val isBert = block.isBert && limits.allowsBert && config.maxBlockSize == Blockwise.MAX_BLOCK_SIZE
        val preferred = BlockOption.sizeExponentFor(config.maxBlockSize)
        val exponent = if (isBert) block.sizeExponent else minOf(block.sizeExponent, preferred)
        val control = BlockOption(block.number, block.more, exponent)
        var evicted: Endpoint? = null
        val time = now()
        val result = lock.withLock {
            assemble(key, message, payload, block, control, time) { evicted = it }.also { uploadCount = uploads.size }
        }
        evicted?.let(onEvicted)
        return result
    }

    /** Called under [lock]. */
    private inline fun assemble(
        key: OperationKey,
        message: CoapMessage,
        payload: ByteArray,
        block: BlockOption,
        control: BlockOption,
        now: Duration,
        onEvicted: (Endpoint?) -> Unit,
    ): Block1Result {
        val kept = uploads.get(key, now)
        val upload = when {
            // The same first block again is no new start, as it is for a resource: with this Partial IV it is the same
            // message, repeated by the network once deduplication forgot it, and would undo what came since.
            kept != null && (block.number > 0L || kept.firstBlock.contentEquals(payload)) -> kept
            block.number > 0L -> return answer(CoapCode.REQUEST_ENTITY_INCOMPLETE, "No earlier blocks of this message")
            else -> Upload(payload).also {
                if (block.more) {
                    onEvicted(uploads.put(key, it, now))
                    onKept()
                }
            }
        }
        val received = upload.body.size.toLong()
        val end = block.offset + payload.size
        val isNext = block.offset == received
        if ((message.options.size1 ?: 0) > maxSize || (isNext && end > maxSize)) {
            // §4.1.3.4.2: a message of more than MAX_UNFRAGMENTED_SIZE SHALL be discarded.
            uploads.remove(key)
            return Block1Result.Answer(
                refusal(CoapCode.REQUEST_ENTITY_TOO_LARGE, null).withOptions { size1(maxSize.toLong()) },
            )
        }
        when {
            isNext -> {
                upload.body.append(payload)
                upload.isUnderWay = block.number > 0L
            }
            // Sent again after its answer was lost. Whether the bytes are the same, decryption says.
            block.more && end <= received -> Unit
            // The message stays, so a stray block does not end it; its sender may still go on, or start over.
            else -> return answer(CoapCode.REQUEST_ENTITY_INCOMPLETE, "Block ${block.number} is out of sequence")
        }
        if (block.more) return Block1Result.Answer(CoapResponse(CoapCode.CONTINUE).withOptions { block1(control) })
        uploads.remove(key)
        val whole = message.toBuilder().apply {
            this.payload = upload.body.toByteArray()
            options {
                remove(CoapOptions.BLOCK1.number)
                remove(CoapOptions.SIZE1.number)
            }
        }.build()
        return Block1Result.Whole(whole, control)
    }

    private fun answer(code: CoapCode, diagnostic: String) = Block1Result.Answer(refusal(code, diagnostic))

    /** An error without protection, with Max-Age 0 like those of OSCORE, so that no proxy answers another request with it (§8.2). */
    private fun refusal(code: CoapCode, diagnostic: String?): CoapResponse =
        (if (diagnostic == null) CoapResponse(code) else CoapResponse.error(code, diagnostic)).withOptions { maxAge(0) }

    /** Answers a request whose last block had [control], in blocks as [requested] if it says so. */
    private inner class Framing(
        private val key: OperationKey,
        private val control: BlockOption?,
        private val requested: BlockOption?,
        private val limits: MessageLimits,
    ) : ResponseFraming {
        override suspend fun frame(response: CoapMessage): CoapMessage {
            // An error without protection goes whole: it is a few bytes, and anyone could have such errors take the
            // places of protected responses.
            val served = if (requested == null || CoapOptions.OSCORE.number !in response.options) {
                CoapResponse.from(response)
            } else {
                val whole = CoapResponse.from(response)
                responses.serve(key, response.token, requested, whole, CONTROL_SIZE, now(), limits)
            }
            return response.toBuilder().apply {
                code = served.code
                replaceOptions(served.options)
                payload = served.payload
                // Only now, as the kept response must not have it: §2.3 of RFC 7959 has it in the answer to the last block.
                control?.let { options { block1(it) } }
            }.build()
        }
    }

    /** Drops what expired; returns when the next of the rest expires, or null when nothing is left. */
    suspend fun expire(now: Duration): Duration? {
        val upload = lock.withLock { uploads.prune(now).also { uploadCount = uploads.size } }
        return listOfNotNull(upload, responses.expire(now)).minOrNull()
    }

    /** Drops everything of [peer], whose endpoint is gone. */
    suspend fun forget(peer: Endpoint) {
        lock.withLock {
            uploads.forget(peer)
            uploadCount = uploads.size
        }
        responses.forget(peer)
    }

    companion object {
        /** The bytes a Block1 option takes at most: one of header, an extended delta, and three of value. */
        private const val CONTROL_SIZE = 5

        /** Whether [options] are those of an OSCORE message with an Outer Block option. */
        fun areIn(options: OptionSet): Boolean {
            var isProtected = false
            // In ascending order: OSCORE is 9, Block2 23 and Block1 27.
            for (option in options) {
                when (option.number) {
                    CoapOptions.OSCORE.number -> isProtected = true
                    CoapOptions.BLOCK1.number, CoapOptions.BLOCK2.number -> return isProtected
                }
            }
            return false
        }
    }
}
