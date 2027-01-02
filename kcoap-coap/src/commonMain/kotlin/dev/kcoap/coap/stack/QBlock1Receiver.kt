package dev.kcoap.coap.stack

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import kotlin.time.Duration

/**
 * The server side of one Q-Block1 upload (RFC 9177 §4.3, §7) as a sans-IO state machine: the blocks of one
 * body, identified by the driver (by peer, method, options and Request-Tag), go in with the driver's handle
 * [R] of their request; [QBlockAction]s come out, and [nextDeadline] says when [onTimer] must run. Every block
 * gets exactly one disposition: [QBlockAction.NoResponse], [QBlockAction.Send231], [QBlockAction.Send408],
 * [QBlockAction.Reject] or, for the block that completes the body, [QBlockAction.Deliver] of the assembled
 * request (without Q-Block1 and Size1), to be answered on that block's request.
 *
 * Blocks are checked by [QBlockCheck] first; this machine checks what needs the body: the same Size1 and SZX
 * on every block (§4.6). Duplicates are ignored (§4.3) and answered like the first copy: with nothing.
 *
 * [BodyMode.NON] (§7.2):
 * - A block of a later MAX_PAYLOADS_SET while earlier sets have gaps gets a 4.08 at once, listing those gaps,
 *   once per set (Figure 5).
 * - A block that completes every set up to its own, when that set is not the last and no later block has
 *   arrived, gets 2.31 with Q-Block1 = the set's last NUM, M set (Figure 3). libcoap's client truncates the
 *   upload after a 2.31 without Q-Block1, so it is always there.
 * - Otherwise the body waits NON_RECEIVE_TIMEOUT × 2^n after the later of the last new block and the last
 *   timer 4.08, then sends a 4.08 listing the missing blocks up to the end of the highest set that arrived,
 *   or, if that set is complete (a 2.31 went out and nothing since), the numbers of the next set (§7.2).
 *   After NON_MAX_RETRANSMIT such 4.08s the body is discarded (Figure 6: at 4, 12, 28 and 60 s, discarded
 *   at 124 s). A new block starts the ladder again.
 * - A 4.08 goes on a request the client still holds. The client releases the tokens a 2.31 confirmed, except
 *   that of the latest 2.31, and keeps those of every later block. So a 4.08 goes on the request of the
 *   highest block that arrived (Figures 5, 6 and 14 put it there too), and from a 2.31 on, on the 2.31's
 *   request until a higher block arrives: a 2.31 can go on a resent block below the highest one, whose
 *   token it releases. A Reset to it discards the body ([onReset], §4.3).
 *
 * [BodyMode.CON] and [BodyMode.RELIABLE] (§7.1, Appendices A and B): every block but the last gets
 * [QBlockAction.NoResponse] (an Empty ACK, or answered on a connection); no 2.31, since §4.3 says it SHOULD
 * NOT be used for Confirmable blocks, and no 4.08 lists. A body that stops is discarded NON_PARTIAL_TIMEOUT
 * after its last block.
 *
 * The final response goes on the request that completed the body. §4.3 requires one of the body's tokens and
 * prefers the last one received; RFC 9177 Figure 5 does this, Figure 14 uses another token of the body. Not
 * thread safe: the driver serializes all calls.
 *
 * With a [window] the body is not assembled, but goes to a handler in pieces: [takeReady] gives out the blocks in order as
 * soon as none is missing before them, and the request delivered has no payload. The blocks that wait, for one before them
 * or for the handler ([onTaken]), have at most [window] bytes, or two sets if that is more. Datagrams know no other way to hold a client back (§7.2: it sends
 * its next set without a 2.31 too), so a Non-confirmable block beyond that is dropped as if it was lost, and asked for again
 * when there is room. A Confirmable one was acknowledged, or will be, and is not sent again, so it ends the body.
 *
 * @param first the first block that arrived, which fixes Size1 and the block size of the body.
 */
internal class QBlock1Receiver<R>(
    first: CoapMessage,
    private val mode: BodyMode,
    private val timing: QBlockTiming,
    now: Duration,
    private val window: Int? = null,
) {
    private val block0 = requireNotNull(first.options.qBlock1) { "Not a Q-Block1 request: $first" }

    /** The body size from Size1 (RFC 9177 §4.6). */
    val size1: Long = requireNotNull(first.options.size1) { "Q-Block1 request without Size1: $first" }.also {
        require(it <= Int.MAX_VALUE) { "Size1 $it too large" }
    }

    val sizeExponent: Int = block0.sizeExponent
    private val unit: Int = block0.size

    /** How many block numbers the body has; an empty body is one empty block. */
    val count: Long = maxOf(1L, (size1 + unit - 1) / unit)

    private val sets = timing.sets

    /**
     * The payloads that arrived, by block number, joined only once the body is complete: what the body holds
     * grows with the blocks a client sends, never with the Size1 it claims (RFC 7959 §7.1), so one small
     * datagram cannot make the receiver allocate a whole body.
     */
    private val chunks = HashMap<Long, ByteArray>()
    private val received = ReceivedBlocks(count)
    private var highestRef: R? = null
    private var lastActivity = now
    private var last408At = Duration.ZERO
    private var retries = 0
    private var reportedSet = -1L
    private var continuedSet = -1L

    /** With a [window]: the first block that [takeReady] did not give out, and how many it gave out that still wait. */
    private var next = 0L
    private var waiting = 0

    /** When the handler last took a block, or [now] at the start. */
    private var takenAt = now

    private val room: Long = if (window == null) count else maxOf(window / unit, 2 * timing.maxPayloads).toLong()

    /** The first block there is no room for. */
    private val end: Long get() = minOf(count, next - waiting + room)

    /** The payload bytes held so far: those of the blocks that arrived, each once, and were not given out. */
    var heldBytes: Long = 0
        private set

    /** Whether the body was delivered. */
    var isComplete: Boolean = false
        private set

    /** Whether the body was given up. */
    var isDiscarded: Boolean = false
        private set

    /** Block [request] arrived on the request [ref]. */
    fun onBlock(now: Duration, request: CoapMessage, ref: R): List<QBlockAction<R>> {
        if (isComplete || isDiscarded) return listOf(QBlockAction.Drop("The body has ended"))
        val options = request.options
        val block = options.qBlock1 ?: return listOf(QBlockAction.Reject(ref, CoapCode.BAD_REQUEST, "No Q-Block1"))
        if (options.size1 != size1) {
            return listOf(QBlockAction.Reject(ref, CoapCode.BAD_REQUEST, "Size1 ${options.size1} differs from $size1 of the body"))
        }
        if (block.sizeExponent != sizeExponent) {
            return listOf(QBlockAction.Reject(ref, CoapCode.BAD_REQUEST, "Block size ${block.size} differs from $unit of the body"))
        }
        val payload = request.payload
        // A BERT block (RFC 8323 §6) covers one number per 1024 bytes; any other block covers one.
        val units = if (block.isBert) maxOf(1L, (payload.size.toLong() + unit - 1) / unit) else 1L
        if (block.number + units > count) {
            return listOf(QBlockAction.Reject(ref, CoapCode.BAD_REQUEST, "Block ${block.number} is beyond Size1 $size1"))
        }
        if (block.number >= end) {
            if (mode == BodyMode.NON) return listOf(QBlockAction.NoResponse(ref))
            isDiscarded = true
            val why = "The blocks come faster than they are used"
            return listOf(QBlockAction.Reject(ref, CoapCode.SERVICE_UNAVAILABLE, why))
        }
        val previousHighest = received.highest
        val isNew = hold(block.number, units, payload)
        if (received.highest > previousHighest) highestRef = ref
        if (isNew) {
            // Only progress counts: a duplicate must not put off asking for what is missing.
            lastActivity = now
            retries = 0
        }
        if (received.isComplete) {
            isComplete = true
            return listOf(QBlockAction.Deliver(ref, assembled(request)))
        }
        if (mode != BodyMode.NON || !isNew) return listOf(QBlockAction.NoResponse(ref))
        val set = sets.of(block.number)
        val gaps = if (set > reportedSet) received.missing(0 until sets.first(set), timing.maxPayloads) else emptyList()
        if (gaps.isNotEmpty()) {
            // §7.2: a block of the next set while earlier ones are missing asks for them at once.
            reportedSet = set
            last408At = now
            return listOf(QBlockAction.Send408(ref, gaps))
        }
        val setEnd = sets.last(set, count)
        if (set > continuedSet && !sets.isLast(set, count) && received.highest <= setEnd && received.hasAllUpTo(setEnd)) {
            continuedSet = set
            // The client releases every token up to setEnd but this one, so later 4.08s go here.
            highestRef = ref
            return listOf(QBlockAction.Send231(ref, setEnd))
        }
        return listOf(QBlockAction.NoResponse(ref))
    }

    /**
     * Keeps what [payload], [units] blocks from [first] on, adds to the body; false when it adds nothing. BERT blocks
     * may overlap: of one that does, only the numbers that are new are kept, or many of them would hold far more than
     * the body.
     */
    private fun hold(first: Long, units: Long, payload: ByteArray): Boolean {
        val new = (first until first + units).filter(received::add)
        if (new.size.toLong() == units) {
            chunks[first] = payload
            heldBytes += payload.size
        } else {
            for (num in new) {
                val start = ((num - first) * unit).toInt()
                val chunk = payload.copyOfRange(start, minOf(start + unit, payload.size))
                chunks[num] = chunk
                heldBytes += chunk.size
            }
        }
        return new.isNotEmpty()
    }

    /**
     * The blocks that are next in the body, in order, for the handler: with a [window] the only way they leave. They wait for
     * the handler until [onTaken] says otherwise.
     */
    fun takeReady(): List<ByteArray> {
        val ready = ArrayList<ByteArray>()
        while (true) {
            val chunk = chunks.remove(next) ?: break
            next++
            heldBytes -= chunk.size
            ready += chunk
        }
        waiting += ready.size
        return ready
    }

    /** Of the blocks that [takeReady] gave out, [waiting] still wait for the handler. */
    fun onTaken(now: Duration, waiting: Int) {
        if (waiting < this.waiting) takenAt = now
        this.waiting = waiting
    }

    /** When [onTimer] must run next, or null once the body ended. */
    fun nextDeadline(): Duration? = when {
        isComplete || isDiscarded -> null
        mode == BodyMode.NON -> maxOf(lastActivity, last408At) + timing.receiveWait(retries)
        else -> maxOf(lastActivity, takenAt) + timing.nonPartialTimeout
    }

    fun onTimer(now: Duration): List<QBlockAction<R>> {
        val deadline = nextDeadline() ?: return emptyList()
        if (now < deadline) return emptyList()
        if (mode != BodyMode.NON) return discard("No block for NON_PARTIAL_TIMEOUT")
        if (retries >= timing.nonMaxRetransmit) return discard("Missing blocks asked for NON_MAX_RETRANSMIT times")
        // Every block was rejected: there is no request to put a 4.08 on, nor anything to keep.
        val ref = highestRef ?: return discard("No block of the body arrived")
        val highestSet = sets.of(received.highest)
        val missing = received.missing(0..sets.last(highestSet, count), timing.maxPayloads)
            .ifEmpty { sets.numbers(highestSet + 1, count).toList() }
            .filter { it < end }
        last408At = now
        if (missing.isEmpty()) {
            // There is no room for more until the handler takes some, for which it has as long as a client that is silent.
            val isOver = now >= maxOf(lastActivity, takenAt) + timing.nonPartialTimeout
            return if (isOver) discard("The handler stopped") else emptyList()
        }
        retries++
        return listOf(QBlockAction.Send408(ref, missing))
    }

    /** The client answered a 4.08 with a Reset: it abandoned the body (RFC 9177 §4.3). */
    fun onReset(now: Duration): List<QBlockAction<R>> =
        if (isComplete || isDiscarded) emptyList() else discard("The client reset a 4.08")

    private fun discard(reason: String): List<QBlockAction<R>> {
        isDiscarded = true
        return listOf(QBlockAction.Discard(reason))
    }

    /** The completing request with the whole body, if that was kept, without Q-Block1 and Size1. */
    private fun assembled(request: CoapMessage): CoapMessage = request.toBuilder().apply {
        payload = if (window == null) joined() else ByteArray(0)
        options {
            remove(CoapOptions.Q_BLOCK1.number)
            remove(CoapOptions.SIZE1.number)
        }
    }.build()

    private fun joined(): ByteArray {
        val body = ByteArray(size1.toInt())
        for (num in chunks.keys.sorted()) {
            val chunk = checkNotNull(chunks[num])
            val offset = (num * unit).toInt()
            chunk.copyInto(body, destinationOffset = offset, endIndex = minOf(chunk.size, body.size - offset))
        }
        chunks.clear()
        return body
    }

    override fun toString(): String = "QBlock1Receiver($size1 bytes, $received, $mode)"
}
