package dev.kcoap.coap.fuzz

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.CoapOption
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.OptionFormat
import dev.kcoap.coap.SignalingOptions
import kotlin.random.Random

/**
 * Mutations of a CoAP message that keep it a CoAP message, so that they get past the codec and into the state machines
 * behind it: another type, code, token or Message ID, options added, dropped, repeated and resized, other block numbers,
 * sizes and M bits, and options, tokens and payloads of messages seen before ([remember]), which is how a message
 * meets state it does not belong to. All choices come from [random].
 */
class MessageMutator(private val random: Random) {
    private val seen = ArrayDeque<CoapMessage>()

    /** Keeps [message] as a source of tokens, Message IDs, options and payloads for later mutations. */
    fun remember(message: CoapMessage) {
        seen.addLast(message)
        if (seen.size > REMEMBERED) seen.removeFirst()
    }

    /** One to three mutations of [message]. */
    fun mutate(message: CoapMessage): CoapMessage {
        var mutated = message
        repeat(random.nextInt(1, 4)) { mutated = mutateOnce(mutated) }
        return mutated
    }

    private fun mutateOnce(message: CoapMessage): CoapMessage {
        val options = message.options.toList()
        return when (random.nextInt(16)) {
            0 -> message.with { type = CoapMessageType.entries.random(random) }
            1 -> message.with { code = CODES.random(random) }
            2 -> message.with { token = anotherToken(message.token) }
            3 -> message.with { messageId = anotherMessageId(message.messageId) }
            4 -> if (options.isEmpty()) message else message.withOptions(options - options.random(random))
            5 -> options.randomOrNull(random)
                ?.let { old -> message.withOptions(options + if (random.nextBoolean()) old else changed(old)) } ?: message
            6, 7 -> options.randomOrNull(random)
                ?.let { old -> message.withOptions(options.map { if (it === old) changed(it) else it }) } ?: message
            8, 9 -> message.withOptions(changedBlocks(options))
            10 -> message.withOptions(options + anyOption())
            11 -> seen.randomOrNull(random)?.options?.toList()?.randomOrNull(random)
                ?.let { message.withOptions(options + it) } ?: message
            12 -> message.with { payload = anotherPayload(message.payload) }
            13 -> missingBlocks(message)
            14 -> {
                val observe = CoapOption.uint(CoapOptions.OBSERVE.number, observeValue())
                message.withOptions(options.filter { it.number != CoapOptions.OBSERVE.number } + observe)
            }
            else -> signaling(message)
        }
    }

    /** An option a request or response may carry, with a value that is right, on a boundary, or too long. */
    fun anyOption(): CoapOption {
        if (random.nextInt(8) == 0) return CoapOption(random.nextInt(0, 2100), random.nextBytes(random.nextInt(0, 10)))
        val definition = CoapOptions.all.random(random)
        if (definition.number in BLOCKS) return CoapOption.uint(definition.number, block().toUint())
        return when (definition.format) {
            OptionFormat.EMPTY -> CoapOption.empty(definition.number)
            OptionFormat.UINT -> CoapOption.uint(definition.number, uint(definition.maxLength))
            else -> {
                val length = random.nextInt(definition.minLength, minOf(definition.maxLength, 12) + 1)
                CoapOption(definition.number, random.nextBytes(length))
            }
        }
    }

    /** A Block, mostly of a number and size that transfers under way have. */
    fun block(): BlockOption = BlockOption(
        number = if (random.nextInt(6) == 0) BOUNDARIES.random(random).coerceAtMost(BlockOption.MAX_NUMBER) else random.nextLong(0, 12),
        more = random.nextBoolean(),
        sizeExponent = if (random.nextInt(8) == 0) random.nextInt(0, 8) else random.nextInt(0, 4),
    )

    private fun changed(option: CoapOption): CoapOption {
        val value = option.value
        val definition = option.definition
        val bytes = when (random.nextInt(6)) {
            0 -> ByteArray(0)
            1 -> value.copyOf(random.nextInt(0, value.size + 1))
            2 -> value + random.nextBytes(random.nextInt(1, 5))
            3 -> random.nextBytes(value.size)
            4 -> random.nextBytes(definition?.maxLength?.let { minOf(it, 300) + 1 } ?: 9)
            else -> return if (definition?.format == OptionFormat.UINT) CoapOption.uint(option.number, uint(definition.maxLength)) else option
        }
        return CoapOption(option.number, bytes)
    }

    /** One field of one block option changed, or one added to a message without. */
    private fun changedBlocks(options: List<CoapOption>): List<CoapOption> {
        val old = options.filter { it.number in BLOCKS && it.length <= 3 }.randomOrNull(random)
            ?: return options + CoapOption.uint(BLOCKS.random(random), block().toUint())
        val block = BlockOption.fromUint(old.uintValue())
        val changed = when (random.nextInt(5)) {
            0 -> BlockOption((block.number + 1).coerceAtMost(BlockOption.MAX_NUMBER), block.more, block.sizeExponent)
            1 -> BlockOption((block.number - 1).coerceAtLeast(0), block.more, block.sizeExponent)
            2 -> BlockOption(block.number, !block.more, block.sizeExponent)
            3 -> BlockOption(block.number, block.more, random.nextInt(0, 8))
            else -> block()
        }
        // Sometimes as another of the four, so Block1 becomes Q-Block1 or Block2.
        val number = if (random.nextInt(5) == 0) BLOCKS.random(random) else old.number
        return options.map { if (it === old) CoapOption.uint(number, changed.toUint()) else it }
    }

    private fun anotherToken(token: ByteArray): ByteArray = when (random.nextInt(4)) {
        0 -> ByteArray(0)
        1 -> random.nextBytes(random.nextInt(1, CoapMessage.MAX_TOKEN_LENGTH + 1))
        2 -> token.copyOf(random.nextInt(0, token.size + 1))
        else -> seen.randomOrNull(random)?.token ?: token
    }

    private fun anotherMessageId(id: Int): Int = when (random.nextInt(3)) {
        0 -> (id + 1) and 0xFFFF
        1 -> random.nextInt(0x10000)
        else -> seen.randomOrNull(random)?.messageId ?: id
    }

    private fun anotherPayload(payload: ByteArray): ByteArray = when (random.nextInt(5)) {
        0 -> ByteArray(0)
        1 -> payload.copyOf(random.nextInt(0, payload.size + 1))
        2 -> payload + random.nextBytes(random.nextInt(1, 40))
        3 -> random.nextBytes(payload.size)
        else -> seen.randomOrNull(random)?.payload ?: payload
    }

    /** A 4.08 with a list of missing blocks (RFC 9177 §5): numbers in a CBOR sequence, right, repeated, or cut off. */
    private fun missingBlocks(message: CoapMessage): CoapMessage = message.with {
        code = CoapCode.REQUEST_ENTITY_INCOMPLETE
        val numbers = List(random.nextInt(0, 12)) { random.nextInt(0, 24).toByte() }
        payload = numbers.toByteArray() + if (random.nextInt(3) == 0) random.nextBytes(random.nextInt(1, 6)) else ByteArray(0)
        options {
            remove(CoapOptions.CONTENT_FORMAT.number)
            contentFormat(if (random.nextInt(6) == 0) ContentFormat.CBOR else ContentFormat.MISSING_BLOCKS_CBOR_SEQ)
        }
    }

    /** A signaling message (RFC 8323 §5), which has no place in a datagram, with options of its code and others. */
    fun signaling(message: CoapMessage): CoapMessage = message.with {
        code = SIGNALS.random(random)
        payload = if (random.nextInt(4) == 0) "bye".encodeToByteArray() else ByteArray(0)
        options {
            clear()
            repeat(random.nextInt(0, 3)) {
                val definition = SignalingOptions.all.random(random)
                val value = when {
                    random.nextInt(4) == 0 -> random.nextBytes(random.nextInt(0, 6))
                    definition.format == OptionFormat.UINT -> CoapOption.uint(definition.number, uint(definition.maxLength)).value
                    else -> ByteArray(definition.minLength)
                }
                add(definition.number, value)
            }
            if (random.nextInt(8) == 0) add(random.nextInt(0, 20), random.nextBytes(random.nextInt(0, 3)))
        }
    }

    /** 0 and 1, which register and deregister (RFC 7641 §2), and numbers a notification may have. */
    private fun observeValue(): Long = when (random.nextInt(4)) {
        0 -> 0
        1 -> 1
        2 -> 0xFFFFFF
        else -> random.nextLong(0, 0x1000000)
    }

    private fun uint(maxLength: Int): Long {
        val value = if (random.nextBoolean()) BOUNDARIES.random(random) else random.nextLong(0, 300)
        return if (maxLength >= 4) value else value and ((1L shl (8 * maxLength)) - 1)
    }

    /** Turned into an Empty message, it loses its token, options and payload, which an Empty one has not (RFC 7252 §4.1). */
    private inline fun CoapMessage.with(change: CoapMessage.Builder.() -> Unit): CoapMessage {
        val changed = toBuilder().apply(change)
        return if (changed.code.isEmpty) CoapMessage.empty(changed.type, changed.messageId) else changed.build()
    }

    private fun CoapMessage.withOptions(options: List<CoapOption>): CoapMessage = with { options { clear(); addAll(options) } }

    companion object {
        private const val REMEMBERED = 48

        val BLOCKS: List<Int> = listOf(CoapOptions.BLOCK1, CoapOptions.BLOCK2, CoapOptions.Q_BLOCK1, CoapOptions.Q_BLOCK2).map { it.number }

        private val BOUNDARIES = listOf(0L, 1L, 0xFFL, 0x100L, 0xFFFFL, 0x10000L, 0xFFFFFL, 0xFFFFFFL, 0x7FFFFFFFL, 0xFFFFFFFFL)
        private val SIGNALS = listOf(CoapCode.CSM, CoapCode.PING, CoapCode.PONG, CoapCode.RELEASE, CoapCode.ABORT, CoapCode(0xFF))

        /** Every method, the responses that steer a transfer or an observation, and codes of reserved classes. */
        private val CODES = listOf(
            CoapCode.EMPTY, CoapCode.GET, CoapCode.POST, CoapCode.PUT, CoapCode.DELETE, CoapCode.FETCH, CoapCode.PATCH,
            CoapCode.IPATCH, CoapCode(0x1F),
            CoapCode.CREATED, CoapCode.VALID, CoapCode.CHANGED, CoapCode.CONTENT, CoapCode.CONTINUE,
            CoapCode.UNAUTHORIZED, CoapCode.BAD_OPTION, CoapCode.NOT_FOUND, CoapCode.REQUEST_ENTITY_INCOMPLETE,
            CoapCode.PRECONDITION_FAILED, CoapCode.REQUEST_ENTITY_TOO_LARGE, CoapCode.TOO_MANY_REQUESTS,
            CoapCode.INTERNAL_SERVER_ERROR, CoapCode.SERVICE_UNAVAILABLE,
            CoapCode(0x20), CoapCode(0x60), CoapCode(0xC0),
        )
    }
}
