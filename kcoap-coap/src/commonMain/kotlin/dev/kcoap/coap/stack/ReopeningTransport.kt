package dev.kcoap.coap.stack

import dev.kcoap.common.asException
import dev.kcoap.log.LogTags
import dev.kcoap.log.LoggerFactory
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.DatagramTransport
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.Volatile
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * A [DatagramTransport] that opens a new one of its kind when the one it has fails, so that the endpoint goes on. Without
 * it a socket that the system took away, as iOS does while an application is suspended, closes the [CoapEndpoint] for good:
 *
 * ```
 * val transport = ReopeningTransport.open { KtorUdpTransport.bind() }
 * val client = CoapClient(transport, scope)
 * ```
 *
 * The endpoint hears of a new socket as of a changed network ([CoapEndpoint.networkChanged]), so its observations register
 * again. What is sent while there is no socket counts as lost: a Confirmable request that was not acknowledged is sent again
 * from the new one (RFC 7252 §4.2). To the server it comes from somebody else then, so a POST whose answer was lost with
 * the old socket runs a second time; OSCORE prevents that, as its replay window does not depend on the address. A request
 * that was acknowledged already gets no answer any more, and times out. When opening fails too it tries again, at first
 * after a second and later once a minute, for as long as the endpoint is open.
 *
 * A server can use it as well. The old transport is closed before the new one is opened, so the same port is free for it.
 *
 * Not for DTLS, whose sessions would be lost with the old transport and nobody told.
 */
public class ReopeningTransport private constructor(
    first: DatagramTransport,
    loggerFactory: LoggerFactory,
    private val open: suspend () -> DatagramTransport,
) : DatagramTransport {
    private val log = loggerFactory.logger(LogTags.TRANSPORT)

    /** Guards [current] against an opening and a [close] at the same time. */
    private val lock = Mutex()

    /** What datagrams go through now; after a failure the one that failed, until the next one is open. */
    @Volatile
    private var current: DatagramTransport = first

    /** Completed under [lock]: from then on nothing is opened. */
    private val closed = CompletableDeferred<Unit>()

    /** How long to wait before the next one is opened; only in [receive]. */
    private var pause = Duration.ZERO

    /** That of the first transport; each later one must take datagrams as large. */
    override val maxDatagramSize: Int = first.maxDatagramSize

    override fun maxDatagramSize(to: Endpoint): Int = current.maxDatagramSize(to)

    override suspend fun send(to: Endpoint, datagram: ByteArray) {
        current.send(to, datagram)
    }

    override suspend fun receive(): DatagramEvent {
        val transport = current
        try {
            return transport.receive().also { pause = Duration.ZERO }
        } catch (thrown: Throwable) {
            val e = failureOf(thrown)
            if (closed.isCompleted) throw e
            log.warn { "$transport failed, opening another: ${e.message}" }
        }
        closeQuietly(transport)
        coroutineScope {
            val opening = launch { openAnother() }
            val watch = launch {
                closed.await()
                opening.cancel()
            }
            opening.join()
            watch.cancel()
        }
        check(!closed.isCompleted) { "$this is closed" }
        return DatagramEvent.LocalAddressChanged
    }

    /** Opens the next transport, however long that takes. */
    private suspend fun openAnother() {
        while (true) {
            delay(pause)
            // One that opens and fails at once must not be opened again and again without a pause either.
            pause = if (pause == Duration.ZERO) FIRST_PAUSE else minOf(pause * 2, LONGEST_PAUSE)
            val next = try {
                open()
            } catch (thrown: Throwable) {
                val e = failureOf(thrown)
                log.warn { "Opening a transport failed: ${e.message}" }
                continue
            }
            val isFit = next.maxDatagramSize >= maxDatagramSize
            if (!isFit || !take(next)) closeQuietly(next)
            check(isFit) {
                "$next takes datagrams of ${next.maxDatagramSize} bytes, and the one before took $maxDatagramSize"
            }
            return
        }
    }

    /** Whether [next] is the one from now on, which it is unless this was closed meanwhile. */
    private suspend fun take(next: DatagramTransport): Boolean = withContext(NonCancellable) {
        lock.withLock {
            if (closed.isCompleted) return@withLock false
            current = next
            log.info { "Goes on with $next" }
            true
        }
    }

    private suspend fun closeQuietly(transport: DatagramTransport): Unit = withContext(NonCancellable) {
        try {
            transport.close()
        } catch (thrown: Throwable) {
            val e = thrown.asException()
            log.debug { "Closing $transport failed: ${e.message}" }
        }
    }

    override suspend fun close() {
        val last = withContext(NonCancellable) {
            lock.withLock {
                closed.complete(Unit)
                current
            }
        }
        last.close()
    }

    override fun toString(): String = "ReopeningTransport($current)"

    public companion object {
        private val FIRST_PAUSE = 1.seconds
        private val LONGEST_PAUSE = 1.minutes

        /**
         * A transport on what [open] opens, now and after each failure. It always has to open the same kind, which reaches
         * the same peers and takes datagrams of the same size.
         *
         * @throws Exception what [open] throws the first time: a port that is taken, for example, is no reason to wait.
         */
        public suspend fun open(
            loggerFactory: LoggerFactory = LoggerFactory.Global,
            open: suspend () -> DatagramTransport,
        ): ReopeningTransport = ReopeningTransport(open(), loggerFactory, open)
    }
}
