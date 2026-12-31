package dev.kcoap.coap.fuzz

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.stack.EndpointEvent
import kotlin.random.Random
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay

/**
 * A peer that speaks CoAP on purpose badly, over the [Wire] it is given: requests of every kind, uploads whose blocks
 * are lost, repeated and out of order, follow-ups to the blocks it got, Echo values sent back, acknowledgements, Resets
 * and responses nobody waits for, each sometimes changed by a [MessageMutator]. It keeps what it needs to tell
 * whether an answer is one to a request of its own.
 */
class Attacker(
    private val world: FuzzWorld,
    private val resources: FuzzResources,
    private val wire: Wire,
    /** Something else to POST now and then: a path and what goes there, such as an EDHOC message. */
    private val special: ((Random) -> Pair<String, ByteArray>)? = null,
    /** Whether what it gets is what the server sent, so that it can be checked. */
    private val isStrict: Boolean = true,
) {
    /** How an [Attacker] sends: a datagram, or a frame on a connection. */
    interface Wire {
        /** Whether messages have types and Message IDs (RFC 7252), and not a stream's order (RFC 8323). */
        val hasMessageIds: Boolean

        /** Sends [message], with other bytes when [isBroken]; returns the messages the peer will read. */
        suspend fun send(message: CoapMessage, isBroken: Boolean): List<CoapMessage>
    }

    private val random = Random(world.random.nextLong())
    private val mutator = MessageMutator(random)
    private var nextMessageId = random.nextInt(0x10000)
    private var nextToken = random.nextInt(0x1000000)
    private val sent = ArrayDeque<CoapMessage>()
    private val received = ArrayDeque<CoapMessage>()

    /** What was asked with each token: any answer to it has to be one to these. */
    private val asked = HashMap<String, MutableSet<Int>>()

    /** The bodies of the FETCH requests with each token and target, null once one had a body that is not all in the message. */
    private val fetched = HashMap<Pair<String, Int>, MutableSet<Int>?>()
    private val usedMessageIds = HashSet<Int>()
    private val unanswered = LinkedHashMap<Int, CoapMessage>()

    /** Runs [count] steps. */
    suspend fun run(count: Int) {
        repeat(count) {
            step()
            delay(if (random.nextInt(30) == 0) random.nextInt(5, 100).seconds else random.nextInt(0, 700).milliseconds)
        }
    }

    private suspend fun step() {
        when (random.nextInt(16)) {
            in 0..5 -> send(request())
            in 6..7 -> upload()
            in 8..10 -> followUp()
            11 -> echo()
            12 -> sent.randomOrNull(random)?.let { put(it) }
            13 -> {
                val messageId = received.randomOrNull(random)?.messageId ?: random.nextInt(0x10000)
                put(CoapMessage.empty(CoapMessageType.entries.random(random), messageId))
            }
            14 -> (received + sent).randomOrNull(random)?.let { put(it, isBroken = true) }
            else -> received.randomOrNull(random)?.let { send(it.toBuilder().apply { messageId = newMessageId() }.build()) }
        }
    }

    /** What a peer of this attacker sent it: checked, remembered and sometimes acknowledged. */
    suspend fun receive(message: CoapMessage) {
        received.addLast(message)
        if (received.size > REMEMBERED) received.removeFirst()
        mutator.remember(message)
        if (message.type == CoapMessageType.ACK || message.type == CoapMessageType.RST) unanswered.remove(message.messageId)
        if (message.isResponse && isStrict) world.checking({ "an attacker got $message" }) { verify(message) }
        if (!wire.hasMessageIds || message.type != CoapMessageType.CON) return
        when (random.nextInt(8)) {
            in 0..4 -> put(CoapMessage.empty(CoapMessageType.ACK, message.messageId))
            5 -> put(CoapMessage.empty(CoapMessageType.RST, message.messageId))
        }
    }

    /** A response belongs to a request with its token, and a block of a body holds that part of it. */
    private fun verify(response: CoapMessage) {
        val requests = asked[response.tokenHex] ?: throw FuzzViolation("no request had its token")
        val isRepresentation = response.code == CoapCode.CONTENT || response.code == CoapCode.CHANGED
        if (!isRepresentation || response.payloadSize == 0) return
        // Not from [FuzzResources]: the link document, or the answer to an EDHOC message.
        if (response.options.contentFormat.let { it != null && it != ContentFormat.OCTET_STREAM }) return
        val stamp = Stamp.read(response.payload)
        if (stamp.request !in requests) throw FuzzViolation("$stamp answers none of the requests with its token")
        val bodies = fetched[response.tokenHex to stamp.request]
        if (bodies != null && stamp.body !in bodies) throw FuzzViolation("$stamp answers a FETCH with another body")
        val block = response.options.block2 ?: response.options.qBlock2
        val offset = block?.offset ?: 0
        if (stamp.index.toLong() * Stamp.SIZE != offset) throw FuzzViolation("$stamp is not at $offset")
    }

    /** RFC 7252 §4.2: a Confirmable message gets an ACK or a Reset; [isExcused] when the endpoint had to drop some. */
    fun checkAnswered() {
        val isExcused = world.events.any { it is EndpointEvent.LimitReached && it.limit in DROPPING }
        if (isExcused || !wire.hasMessageIds) return
        unanswered.values.firstOrNull()?.let {
            world.violation("${unanswered.size} Confirmable messages got neither ACK nor Reset, such as $it")
        }
    }

    private fun request(): CoapMessage {
        if (special != null && random.nextInt(3) == 0) {
            val (path, body) = special(random)
            return CoapMessage.request(CoapCode.POST) {
                messageId = newMessageId()
                token = newToken()
                payload = body
                options { uriPath(path) }
            }
        }
        val kind = resources.kinds.random(random)
        val method = listOf(
            CoapCode.GET, CoapCode.GET, CoapCode.GET, CoapCode.FETCH, CoapCode.FETCH, CoapCode.POST, CoapCode.PUT,
            CoapCode.PATCH, CoapCode.IPATCH, CoapCode.DELETE,
        ).random(random)
        return CoapMessage.request(method) {
            type = if (random.nextInt(3) == 0) CoapMessageType.NON else CoapMessageType.CON
            messageId = newMessageId()
            token = newToken()
            if (method != CoapCode.GET && method != CoapCode.DELETE) payload = Stamp.body(random.nextInt(), 0, 0, random.nextInt(0, 6))
            options {
                if (random.nextInt(20) == 0) uriPath("/.well-known/core") else uriPath(kind.path)
                // Few different ones, so that transfers of the same thing meet.
                uriQuery("a=${random.nextInt(0, 3)}")
                // Now and then without, which a server refuses for a FETCH, PATCH or iPATCH body (RFC 8132 §2.3.1).
                if (random.nextInt(8) != 0) contentFormat(ContentFormat.OCTET_STREAM)
                if (random.nextInt(3) == 0) observe(random.nextLong(0, 2).let { if (random.nextInt(4) == 0) 1 else 0 })
                when (random.nextInt(8)) {
                    0, 1 -> block2(BlockOption(0, false, random.nextInt(0, 4)))
                    2 -> block2(mutator.block())
                    3 -> qBlock2(BlockOption(0, random.nextBoolean(), random.nextInt(0, 4)))
                    4 -> repeat(random.nextInt(1, 5)) { addQBlock2(mutator.block()) }
                }
                when (random.nextInt(12)) {
                    0 -> noResponse(random.nextInt(0, 32))
                    1 -> requestTag(byteArrayOf(random.nextInt(0, 3).toByte()))
                    2 -> accept(ContentFormat.OCTET_STREAM)
                    3 -> etag(byteArrayOf(0, random.nextInt(0, 9).toByte()))
                }
            }
        }
    }

    /** The blocks of one body, in Block1 or Q-Block1, not all of them, not always in order. */
    private suspend fun upload() {
        val exponent = random.nextInt(0, 4)
        val size = 1 shl (exponent + 4)
        val body = Stamp.body(random.nextInt(), 0, 0, random.nextInt(1, 40))
        val isQBlock = random.nextInt(3) == 0
        val template = request().toBuilder().apply {
            code = listOf(CoapCode.POST, CoapCode.PUT, CoapCode.FETCH, CoapCode.PATCH).random(random)
            options {
                MessageMutator.BLOCKS.forEach { remove(it) }
                if (isQBlock) requestTag(byteArrayOf(random.nextInt(0, 3).toByte())) else size1(body.size.toLong())
            }
        }.build()
        var blocks = (0..(body.size - 1) / size).toList()
        if (random.nextInt(3) == 0) blocks = blocks.shuffled(random)
        if (random.nextBoolean()) blocks = blocks.filter { random.nextInt(8) != 0 }
        if (random.nextInt(3) == 0) blocks = blocks + blocks.take(3)
        for (number in blocks) {
            val from = number * size
            val part = body.copyOfRange(from, minOf(body.size, from + size))
            send(
                template.toBuilder().apply {
                    messageId = newMessageId()
                    if (random.nextInt(4) != 0) token = newToken()
                    payload = part
                    options {
                        val block = BlockOption(number.toLong(), from + size < body.size, exponent)
                        if (isQBlock) qBlock1(block) else block1(block)
                    }
                }.build(),
                calm = 12,
            )
            if (random.nextInt(4) != 0) delay(random.nextInt(0, 40).milliseconds)
        }
    }

    /** Asks for more of a response that came in blocks: the next one, any other, or a list (RFC 9177 §4.4). */
    private suspend fun followUp() {
        val response = received.filter { it.options.hasBlock2() }.randomOrNull(random) ?: return
        val request = sent.lastOrNull { it.isRequest && it.hasToken(response.token) } ?: return
        val isQBlock = CoapOptions.Q_BLOCK2.number in response.options
        val block = response.options.block2 ?: response.options.qBlock2 ?: return
        send(
            request.toBuilder().apply {
                messageId = newMessageId()
                if (random.nextInt(3) != 0) token = newToken()
                // Without its body, as RFC 7959 §2.7 has it, or with it, as kcoap's client does.
                if (random.nextInt(3) == 0) payload = ByteArray(0)
                options {
                    (MessageMutator.BLOCKS + CoapOptions.OBSERVE.number).forEach { remove(it) }
                    val number = if (random.nextInt(4) == 0) random.nextLong(0, 40) else block.number + 1
                    if (!isQBlock) {
                        block2(BlockOption(number, false, block.sizeExponent.coerceAtMost(6)))
                    } else if (random.nextBoolean()) {
                        qBlock2(BlockOption(number, true, block.sizeExponent))
                    } else {
                        repeat(random.nextInt(1, 6)) { addQBlock2(BlockOption(random.nextLong(0, 40), false, block.sizeExponent)) }
                    }
                }
            }.build(),
        )
    }

    /** Sends a request again with the Echo value it was answered with (RFC 9175 §2.3). */
    private suspend fun echo() {
        val challenge = received.filter { it.options.echo != null }.randomOrNull(random) ?: return
        val value = challenge.options.echo ?: return
        val request = sent.lastOrNull { it.isRequest && it.hasToken(challenge.token) } ?: return
        send(request.toBuilder().apply { messageId = newMessageId(); options { echo(value) } }.build())
    }

    /** [message] as it is, or one time in [calm] changed. */
    private suspend fun send(message: CoapMessage, calm: Int = 3) {
        put(if (random.nextInt(calm) == 0) mutator.mutate(message) else message)
    }

    private suspend fun put(message: CoapMessage, isBroken: Boolean = false) {
        // Before it goes out, since the answer to it may be there before the call returns.
        record(message)
        for (read in wire.send(message, isBroken)) {
            if (isBroken) record(read)
            expectAnswer(read)
        }
    }

    private fun expectAnswer(read: CoapMessage) {
        if (wire.hasMessageIds && read.type != CoapMessageType.ACK && read.type != CoapMessageType.RST) {
            // A Message ID used before is answered as before, a Non-confirmable one not at all (RFC 7252 §4.5).
            // The network may bring the later one first, so neither of the two is waited for.
            val isNew = usedMessageIds.add(read.messageId)
            if (isNew && read.type == CoapMessageType.CON) unanswered[read.messageId] = read
            if (!isNew && read.type == CoapMessageType.NON) unanswered.remove(read.messageId)
        }
    }

    private fun record(message: CoapMessage) {
        sent.addLast(message)
        if (sent.size > REMEMBERED) sent.removeFirst()
        mutator.remember(message)
        val token = message.tokenHex
        val request = Stamp.requestId(message.code, message.options.path, message.options.uriQuery)
        asked.getOrPut(token) { mutableSetOf() } += request
        if (message.code != CoapCode.FETCH) return
        // A FETCH without a body may continue one with (RFC 7959 §2.7), and a block of a body is not the body.
        val isWhole = message.payloadSize > 0 && MessageMutator.BLOCKS.none { it in message.options && it != CoapOptions.BLOCK2.number }
        val key = token to request
        if (!isWhole || key in fetched && fetched[key] == null) {
            fetched[key] = null
        } else {
            fetched.getOrPut(key) { mutableSetOf() }?.add(Stamp.bodyId(message.payload))
        }
    }

    private fun dev.kcoap.coap.OptionSet.hasBlock2() = CoapOptions.BLOCK2.number in this || CoapOptions.Q_BLOCK2.number in this

    private fun newMessageId(): Int = nextMessageId.also { nextMessageId = (it + 1) and 0xFFFF }

    private fun newToken(): ByteArray = (nextToken++).let { byteArrayOf((it shr 16).toByte(), (it shr 8).toByte(), it.toByte()) }

    private companion object {
        const val REMEMBERED = 60

        val DROPPING = setOf(
            EndpointEvent.LimitReached.Limit.DEDUPLICATION_ENTRIES, EndpointEvent.LimitReached.Limit.DEDUPLICATION_ENTRIES_PER_PEER,
        )
    }
}
