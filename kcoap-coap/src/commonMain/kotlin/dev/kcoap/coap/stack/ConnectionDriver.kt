package dev.kcoap.coap.stack

import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.codec.MessageCodec
import dev.kcoap.common.asException
import dev.kcoap.log.LogTags
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Connection
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.MessageConnection
import dev.kcoap.transport.PeerIdentity
import kotlin.concurrent.Volatile
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineName
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield

/** What a [ConnectionDriver] reports to the endpoint that owns it. */
internal interface ConnectionOwner {
    /** The endpoint's clock. */
    fun now(): Duration

    /** Checks that the clock advances with the dispatcher's. */
    val clockCheck: ClockCheck

    /** Throws an exception like [CoapEndpoint.closeCause] once the endpoint is closed. */
    fun ensureOpen()

    /** A request arrived on [driver]; it is answered through [ConnectionDriver.link]. */
    suspend fun onRequest(driver: ConnectionDriver, message: CoapMessage, sequence: Long)

    /** A response or notification arrived on [driver]. */
    suspend fun onResponse(driver: ConnectionDriver, message: CoapMessage)

    /** [driver]'s connection is over; called once. Its transport closes later, once what is queued went out. */
    suspend fun onClosed(driver: ConnectionDriver, reason: String)

    /** The transport of [driver] is closed and its coroutines ended; called once, after [onClosed]. */
    suspend fun onGone(driver: ConnectionDriver)

    fun onEvent(event: EndpointEvent)
}

/**
 * Runs one connection of CoAP over a reliable transport: a reader feeds [ReliableMessaging] what
 * arrives, a writer sends what it produces in exactly that order, and a timer loop fires its deadlines.
 * All state is behind one lock that is never held across a suspension; writes are queued under it, so
 * the order on the wire is the state machine's order however many coroutines send at once.
 *
 * What a peer that does not read can make this side keep is bounded. Requests and responses wait while
 * [HIGH_WATER_MARK] is queued. Signaling does not wait, since a Pong is owed whatever else is queued
 * (RFC 8323 §5.4), and neither does the refusal of a request ([refuse]), but a peer that leaves too many of either
 * unread is aborted ([ReliableMessaging.limitPongs], [ReliableMessaging.limitRefusals]).
 * Reading does not stop for what is queued: two peers that send each other large bodies would both stop, and wait
 * for each other. A peer that takes nothing for [ReliableTransportConfig.writeStallTimeout] is dropped.
 *
 * Once the connection is over, what is queued, a last Release or Abort included, still goes out while the peer
 * takes it; then the writer ends, by force if need be, and the transport closes ([finish]).
 */
internal class ConnectionDriver(
    val connection: Connection,
    val isInitiator: Boolean,
    private val owner: ConnectionOwner,
    private val scope: CoroutineScope,
    config: CoapEndpointConfig,
) {
    val peer: Endpoint = connection.remote

    /** How the exchange layer sends and answers on this connection. */
    val link: ConnectionLink = ConnectionLink(this, owner, config)
    private val reliableConfig = config.reliable
    private val log = config.loggerFactory.logger(LogTags.COAP_EXCHANGE).with("peer" to peer)
    private val lock = Mutex()
    private val framing = when (connection) {
        is ByteStreamConnection -> Framing.BYTE_STREAM
        is MessageConnection -> Framing.MESSAGE_STREAM
    }
    private val messaging =
        ReliableMessaging(peer, framing, isInitiator, reliableConfig, config.interceptors, config.loggerFactory, reportsWrites = true)
    private val outbound = Channel<ConnectionEffect.Write>(Channel.UNLIMITED)

    /** What [outbound] holds, with [MESSAGE_OVERHEAD] for each message; raised under [lock] only. */
    private val queuedBytes = MutableStateFlow(0L)

    /** How many of the messages in [outbound] are Pongs. */
    private val queuedPongs = MutableStateFlow(0)

    /** How many of the messages in [outbound] refuse a request ([refuse]). */
    private val queuedRefusals = MutableStateFlow(0)

    /** How often the transport took a piece of what was written: the progress [finish] looks for. */
    @Volatile
    private var writes = 0L

    /** The sizes of the last [MESSAGES_IN_TRANSIT] messages on a transport that takes them whole; used by the writer only. */
    private val recentSizes = ArrayDeque<Int>()

    /** What the transport may still have to send of what it took; used by the writer only. */
    private val backlog = TransportBacklog(reliableConfig.writeStallTimeout)
    private val wakeups = Channel<Unit>(Channel.CONFLATED)
    private val pings = HashMap<PendingPing, CompletableDeferred<Boolean>>()
    private var writer: Job? = null
    private var reader: Job? = null

    /** Completes when the peer's first CSM arrived; fails if the connection closes before. */
    val established: CompletableDeferred<Unit> = CompletableDeferred()

    /** Completes with the reason once the connection is over. */
    val closed: CompletableDeferred<String> = CompletableDeferred()

    /** Completes once the owner cleaned up after the close, so the peer's slot is free. */
    val retired: CompletableDeferred<Unit> = CompletableDeferred()

    /** The peer's settings from its CSMs. */
    @Volatile
    var settings: PeerSettings = PeerSettings.BASE
        private set

    /** Whether new requests may go out here: the CSMs are exchanged and nobody released or closed it. */
    @Volatile
    var isUsable: Boolean = false
        private set

    /** Until when the peer asked not to connect to it again as it released the connection (RFC 8323 §5.5). */
    @Volatile
    var holdOffUntil: Duration? = null
        private set

    val peerIdentity: PeerIdentity get() = connection.peerIdentity

    /** The message framing, for sizing blocks. */
    val codec: MessageCodec get() = framing.codec

    /**
     * Queues the CSM, then starts writing and the timers; reading starts with [startReading]. The state machine
     * starts first, since a peer may send its own CSM at once, and on a multi-threaded dispatcher the reader would
     * see it. A connection this side opens starts with one exchange counted for its opener, so it is not released
     * as idle before [handOver].
     *
     * Not suspending, so that the owner registers and starts a driver in one step under its own lock, and
     * a close in between can never find it registered but not started. Until this returns nothing else can
     * reach the driver, so its lock is free; starting only queues the CSM, which [absorb] does.
     *
     * The writer starts whatever happens, also in a scope that is cancelled already or before the writer gets its turn:
     * only its end closes the transport, and nobody else would.
     */
    @OptIn(DelicateCoroutinesApi::class)
    fun start() {
        limitMessageSize()
        check(lock.tryLock()) { "$this is in use before it started" }
        try {
            messaging.start(owner.now())
            if (isInitiator) messaging.exchangeOpened()
            absorb(messaging.takeEffects())
        } finally {
            lock.unlock()
        }
        wakeups.trySend(Unit)
        writer = scope.launch(CoroutineName("coap-connection-writer"), CoroutineStart.ATOMIC) { writeLoop() }
        reader = scope.launch(CoroutineName("coap-connection-reader"), CoroutineStart.LAZY) { readLoop() }
        scope.launch(CoroutineName("coap-connection-timers")) { timerLoop() }
    }

    /** Every message is checked on arrival as well, so a transport that fails to set its limit is used without one. */
    private fun limitMessageSize() {
        if (connection !is MessageConnection) return
        try {
            connection.limitMessageSize(reliableConfig.maxMessageSize)
        } catch (thrown: Throwable) {
            val e = thrown.asException()
            log.debug { "The transport sets no limit for the messages it takes: ${e.message}" }
        }
    }

    /**
     * Starts reading, after [start]. The owner reports the connection as opened in between, outside its lock, so
     * every event of what the peer sends, its CSM first, comes after that report. A driver closed in between reads
     * nothing.
     */
    fun startReading() {
        reader?.start()
    }

    /**
     * Waits until the connection is usable, or else gone. It may be usable already: the CSM of the peer may have come
     * since the caller looked.
     */
    suspend fun awaitSettled() {
        try {
            established.await()
            if (isUsable) return
        } catch (e: CoapException) {
            // Closed before the CSM exchange: wait until it is gone.
        }
        retired.await()
    }

    // ---------------------------------------------------------------- what the endpoint asks for

    /**
     * Sends a request or a response.
     *
     * @throws CoapException with [CoapException.Reason.CONNECTION_CLOSED] or
     *   [CoapException.Reason.MESSAGE_TOO_LARGE].
     */
    suspend fun send(message: CoapMessage) {
        while (true) {
            queuedBytes.first { it < HIGH_WATER_MARK }
            // Looked at again under the lock, or all that waited would go at once. The close empties the count.
            val sent = withMessaging { now -> (queuedBytes.value < HIGH_WATER_MARK).also { if (it) send(now, message) } }
            if (sent) return
        }
    }

    /**
     * Answers the request delivered with [sequence]: RFC 8323 §3.3 requires the response on the same
     * connection. A response for a connection that closed meanwhile is lost, as messages in flight may
     * be (RFC 8323 §3.4). The request counts as answered however this ends, cancelled included, so Pongs
     * with Custody and a Release drain never wait for it.
     */
    suspend fun respond(sequence: Long, response: CoapMessage) {
        answer(sequence, response) { send(response) }
    }

    /**
     * Like [respond], for the few bytes of a [response] that the reader sends in place of handling the request: it does
     * not wait while much is queued, since nothing would be read meanwhile. Two peers that send each other more large
     * requests than they handle would otherwise wait for each other until one drops the connection. How many may be
     * queued is limited instead ([ReliableMessaging.limitRefusals]).
     */
    suspend fun refuse(sequence: Long, response: CoapMessage) {
        answer(sequence, response) { withMessaging { now -> send(now, response, isRefusal = true) } }
    }

    private suspend inline fun answer(sequence: Long, response: CoapMessage, send: () -> Unit) {
        try {
            send()
        } catch (e: CoapException) {
            if (e.reason != CoapException.Reason.CONNECTION_CLOSED) throw e
            log.debug { "Response ${response.code} not sent: ${e.message}" }
        } finally {
            withContext(NonCancellable) { answered(sequence) }
        }
    }

    /** The request delivered with [sequence] is done without a response (RFC 7967), for Custody and Release. */
    suspend fun answered(sequence: Long) {
        withMessaging { answered(sequence) }
    }

    /**
     * The opener hands the connection over to the [count] callers that waited for it: each gets an exchange
     * counted, in one step with dropping the opener's own (see [start]), so the idle Release (RFC 8323 §5.5)
     * cannot start before they ran, however late a single-threaded event loop resumes them. False when the
     * connection no longer takes requests; the opener's count goes either way.
     */
    suspend fun handOver(count: Int): Boolean = withMessaging {
        val usable = isEstablished && !isReleasing
        if (usable) repeat(count) { exchangeOpened() }
        exchangeClosed(null)
        usable
    }

    /**
     * Counts a new exchange on this connection, if it still takes new requests: checked and counted under
     * the lock, so an idle Release (RFC 8323 §5.5) cannot start between the two. False when the connection
     * is being released or is gone; the caller then waits for the next one.
     */
    suspend fun reserve(): Boolean = withMessaging(signal = false) {
        (isEstablished && !isReleasing).also { if (it) exchangeOpened() }
    }

    /** An exchange ended; [tokenHex] is its token if no newer exchange took it over. */
    suspend fun exchangeClosed(tokenHex: String?) {
        withMessaging { exchangeClosed(tokenHex) }
    }

    /** Sends a Ping (RFC 8323 §5.4); true when the Pong arrives within [timeout]. */
    suspend fun ping(custody: Boolean, timeout: Duration): Boolean {
        val answer = CompletableDeferred<Boolean>()
        val ping = withMessaging { now -> ping(now, custody).also { pings[it] = answer } }
        var answered: Boolean? = null
        try {
            answered = withTimeoutOrNull(timeout) { answer.await() }
            return answered == true
        } finally {
            // Timed out or cancelled: the ping is forgotten either way, so it holds nothing.
            if (answered == null) {
                withContext(NonCancellable) {
                    withMessaging {
                        cancelPing(ping)
                        pings.remove(ping)
                    }
                }
            }
        }
    }

    /** Sends a Release (RFC 8323 §5.5); the peer is expected to close. */
    suspend fun release(diagnostic: String) {
        withMessaging { now -> release(now, diagnostic) }
    }

    /** See [ReliableMessaging.probe]. */
    suspend fun probe() {
        withMessaging { now -> probe(now) }
    }

    /** Sends an Abort (RFC 8323 §5.6) and closes. */
    suspend fun abort(diagnostic: String) {
        withMessaging { abort(diagnostic) }
    }

    /**
     * Releases and closes at once, unless that happened before, then waits up to [flushTimeout] for what is queued to
     * be written and the transport to close. A peer that has not taken it by then loses it: the writer is cancelled,
     * and the transport gets as long again to close.
     */
    suspend fun shutdown(diagnostic: String, flushTimeout: Duration) {
        withMessaging { now -> shutdown(now, diagnostic) }
        val writer = writer ?: return
        if (withTimeoutOrNull(flushTimeout) { writer.join() } != null) return
        log.debug { "$peer did not take what was queued within $flushTimeout" }
        writer.cancel()
        withTimeoutOrNull(flushTimeout) { writer.join() }
    }

    // ---------------------------------------------------------------- driving the state machine

    private suspend fun <T> withMessaging(signal: Boolean = true, block: ReliableMessaging.(now: Duration) -> T): T {
        var effects: List<ConnectionEffect> = emptyList()
        val result = try {
            lock.withLock {
                try {
                    messaging.block(owner.now())
                } finally {
                    effects = messaging.takeEffects()
                    absorb(effects)
                    messaging.limitPongs(queuedPongs.value)
                    messaging.limitRefusals(queuedRefusals.value)
                    val more = messaging.takeEffects()
                    if (more.isNotEmpty()) {
                        absorb(more)
                        effects = effects + more
                    }
                }
            }
        } finally {
            // The state machine committed to these effects, which may be another exchange's or the close of
            // the connection, so they run to the end even when the caller was cancelled meanwhile.
            if (effects.isNotEmpty()) withContext(NonCancellable) { execute(effects) }
            if (signal) wakeups.trySend(Unit)
        }
        return result
    }

    /** The effects that must happen under the lock: writes in order, and state the endpoint reads without it. */
    private fun absorb(effects: List<ConnectionEffect>) {
        for (effect in effects) {
            when (effect) {
                is ConnectionEffect.Write -> {
                    queuedBytes.update { it + effect.queuedSize }
                    if (effect.isPong) queuedPongs.update { it + 1 }
                    if (effect.isRefusal) queuedRefusals.update { it + 1 }
                    outbound.trySend(effect)
                }
                is ConnectionEffect.Established -> settings = effect.settings
                is ConnectionEffect.PingAnswered -> pings.remove(effect.ping)?.complete(true)
                is ConnectionEffect.PingFailed -> pings.remove(effect.ping)?.complete(false)
                // Here and not in [execute], as the close may be executed before the Release that came ahead of it.
                // A second Release that names none does not take the Hold-Off of the first one back.
                is ConnectionEffect.PeerReleased -> effect.holdOff?.let { holdOffUntil = owner.now() + it }
                is ConnectionEffect.Closed -> {
                    outbound.close()
                    queuedBytes.value = 0
                }
                else -> Unit
            }
        }
        if (messaging.isEstablished) settings = messaging.peerSettings
        isUsable = messaging.isEstablished && !messaging.isReleasing
    }

    /**
     * Executes [effects] in order, each behind its own boundary: they belong to different exchanges, and the state
     * machine reports the close only once, so a [ConnectionEffect.Closed] skipped because of an effect before it
     * would leave the connection registered for good. A CancellationException is a failure like any other here, since
     * under [NonCancellable] it is never the calling coroutine's.
     */
    private suspend fun execute(effects: List<ConnectionEffect>) {
        for (effect in effects) {
            try {
                execute(effect)
            } catch (thrown: Throwable) {
                val e = thrown.asException()
                log.error(e) { "Failed to ${effect.purpose}" }
            }
        }
    }

    private suspend fun execute(effect: ConnectionEffect) {
        when (effect) {
            is ConnectionEffect.DeliverRequest -> owner.onRequest(this, effect.message, effect.sequence)
            is ConnectionEffect.DeliverResponse -> owner.onResponse(this, effect.message)
            is ConnectionEffect.Established -> established.complete(Unit)
            is ConnectionEffect.Closed -> {
                established.completeExceptionally(
                    CoapException("The connection to $peer closed: ${effect.reason}", CoapException.Reason.CONNECTION_CLOSED),
                )
                if (closed.complete(effect.reason)) {
                    try {
                        owner.onClosed(this, effect.reason)
                    } finally {
                        scope.launch(CoroutineName("coap-connection-close")) { finish() }
                    }
                }
            }
            is ConnectionEffect.Event -> owner.onEvent(effect.event)
            is ConnectionEffect.Write, is ConnectionEffect.PingAnswered, is ConnectionEffect.PingFailed,
            is ConnectionEffect.PeerReleased,
            -> Unit
        }
    }

    /** What an effect does, for the log line about one that failed. */
    private val ConnectionEffect.purpose: String
        get() = when (this) {
            is ConnectionEffect.DeliverRequest -> "deliver a request from $peer"
            is ConnectionEffect.DeliverResponse -> "deliver a response from $peer"
            is ConnectionEffect.Established -> "report the connection to $peer as established"
            is ConnectionEffect.Closed -> "end the exchanges of the connection to $peer"
            is ConnectionEffect.Event -> "report ${event::class.simpleName}"
            is ConnectionEffect.Write, is ConnectionEffect.PingAnswered, is ConnectionEffect.PingFailed,
            is ConnectionEffect.PeerReleased,
            -> "update the connection to $peer"
        }

    /**
     * Reads until the connection ends. After each read it yields, so the handlers of the requests it delivered
     * get to run before the next read on a dispatcher of one thread: a peer that writes many requests back to
     * back, such as the blocks of a Q-Block1 body (RFC 9177 Appendix B), then does not run the endpoint into
     * [CoapEndpointConfig.maxConcurrentRequests] while every request is waiting to start. The reader still never
     * waits for a handler. A read that the transport cancels, while nobody cancelled the reader, has failed: the
     * connection is over, and only [ReliableMessaging.onTransportClosed] frees its place.
     */
    private suspend fun readLoop() {
        val reason = try {
            when (connection) {
                is ByteStreamConnection -> {
                    val buffer = ByteArray(READ_BUFFER_SIZE)
                    while (!closed.isCompleted) {
                        val count = connection.read(buffer, 0, buffer.size)
                        if (count < 0) break
                        if (count > 0) withMessaging { now -> onReceived(now, buffer.copyOf(count)) }
                        yield()
                    }
                }
                is MessageConnection -> {
                    while (!closed.isCompleted) {
                        val message = connection.receive() ?: break
                        withMessaging { now -> onReceived(now, message) }
                        yield()
                    }
                }
            }
            "closed by the peer"
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            if (!closed.isCompleted) log.debug { "Reading failed: ${e.message}" }
            "reading failed: ${e.message}"
        }
        withMessaging { onTransportClosed(reason) }
    }

    /** Writes what is queued until the connection is over and the queue empty, then closes the transport. */
    private suspend fun writeLoop() {
        try {
            for (message in outbound) {
                if (!write(message.bytes)) {
                    log.debug { "$peer takes no data; dropping the connection" }
                    withMessaging { onTransportClosed("the peer took no data for ${reliableConfig.writeStallTimeout}") }
                    break
                }
                queuedBytes.update { it - message.queuedSize }
                if (message.isPong) queuedPongs.update { it - 1 }
                if (message.isRefusal) queuedRefusals.update { it - 1 }
                message.ping?.let { ping -> withMessaging { now -> pingWritten(now, ping, backlog.remaining(now)) } }
            }
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            log.debug { "Writing failed: ${e.message}" }
            // A peer that ends the connection may have said why, in a Release, an Abort, a TLS alert or a Close frame.
            withTimeoutOrNull(REASON_TIMEOUT) { closed.await() }
            withMessaging { onTransportClosed("writing failed: ${e.message}") }
        } finally {
            closeTransport()
        }
    }

    /**
     * Writes one message; false when the peer took nothing for the write-stall timeout. A byte stream takes a message
     * in pieces of [WRITE_CHUNK], each with the whole timeout, so a large message on a slow link is no stall. A
     * transport that takes messages whole shows no progress within one, so it gets the timeout for every such piece
     * of the largest message that it may still be sending, this one or one before it in its own queues.
     */
    private suspend fun write(bytes: ByteArray): Boolean {
        when (connection) {
            is ByteStreamConnection -> {
                if (bytes.size <= WRITE_CHUNK) return progresses(1, bytes.size) { connection.write(bytes) }
                for (offset in bytes.indices step WRITE_CHUNK) {
                    val piece = bytes.copyOfRange(offset, minOf(offset + WRITE_CHUNK, bytes.size))
                    if (!progresses(1, piece.size) { connection.write(piece) }) return false
                }
                return true
            }
            is MessageConnection -> {
                recentSizes.addLast(bytes.size)
                if (recentSizes.size > MESSAGES_IN_TRANSIT) recentSizes.removeFirst()
                return progresses(1 + recentSizes.max() / WRITE_CHUNK, bytes.size) { connection.send(bytes) }
            }
        }
    }

    /** Runs [write], of [bytes], for at most [pieces] times the write-stall timeout; false when that passed. */
    private suspend fun progresses(pieces: Int, bytes: Int, write: suspend () -> Unit): Boolean {
        val timeout = reliableConfig.writeStallTimeout
        if (timeout == null) write() else withTimeoutOrNull(timeout * pieces) { write() } ?: return false
        writes++
        backlog.written(owner.now(), bytes, inTransit = recentSizes.sumOf { it.toLong() })
        return true
    }

    /** Closes the transport, which must not wait for its peer without a limit; cancels a close that does. */
    private suspend fun closeTransport(): Unit = withContext(NonCancellable) {
        try {
            withTimeoutOrNull(CLOSE_TIMEOUT) { connection.close() } ?: log.debug { "$peer: closing took more than $CLOSE_TIMEOUT" }
        } catch (thrown: Throwable) {
            val e = thrown.asException()
            log.debug { "Closing failed: ${e.message}" }
        }
    }

    /**
     * Ends what the connection holds once it is over: the writer when its queue is empty, or when the peer took nothing
     * more for [CLOSE_TIMEOUT], and with it the transport and the reader. Only then is the connection reported as gone,
     * so a peer that does not read cannot make this side drop connections it still holds and accept others in their
     * place.
     */
    private suspend fun finish() {
        val writer = writer
        if (writer != null) {
            do {
                val before = writes
                val ended = withTimeoutOrNull(CLOSE_TIMEOUT) { writer.join() } != null
            } while (!ended && writes != before)
            writer.cancel()
            writer.join()
        }
        reader?.cancel()
        owner.onGone(this)
    }

    private suspend fun timerLoop() {
        while (!closed.isCompleted) {
            val next = lock.withLock { messaging.nextDeadline() }
            val wait = next?.minus(owner.now())
            when {
                wait == null -> wakeups.receive()
                wait.isPositive() -> {
                    val before = owner.now()
                    if (withTimeoutOrNull(wait) { wakeups.receive() } == null) owner.clockCheck.afterTimeout(wait, owner.now() - before)
                }
            }
            try {
                withMessaging(signal = false) { now -> onTimer(now) }
            } catch (thrown: Throwable) {
                val e = failureOf(thrown)
                log.error(e) { "Timer processing failed" }
            }
        }
    }

    override fun toString(): String = "ConnectionDriver($peer, initiator=$isInitiator)"

    companion object {
        /** How long a peer may take nothing once the connection is over, and how long the transport may take to close. */
        val CLOSE_TIMEOUT = 10.seconds

        /** How long after a failed write the reader may take to find the peer's reason, which has mostly arrived. */
        private val REASON_TIMEOUT = 500.milliseconds

        private const val READ_BUFFER_SIZE = 8192

        /** Requests and responses wait while this much is queued; one larger message still passes. */
        private const val HIGH_WATER_MARK = 256L * 1024

        /** What a queued message costs on the heap beside its bytes, about: many small ones are bounded too. */
        private const val MESSAGE_OVERHEAD = 64

        /** What a byte stream must take within the write-stall timeout. */
        private const val WRITE_CHUNK = 16 * 1024

        /** More messages than a transport holds in queues of its own: about twenty for ktor's WebSockets. */
        private const val MESSAGES_IN_TRANSIT = 32

        private val ConnectionEffect.Write.queuedSize: Int get() = bytes.size + MESSAGE_OVERHEAD
    }
}
