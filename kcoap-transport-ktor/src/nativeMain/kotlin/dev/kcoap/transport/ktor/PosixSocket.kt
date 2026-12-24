@file:OptIn(ExperimentalForeignApi::class)

package dev.kcoap.transport.ktor

import io.ktor.network.selector.SelectInterest
import io.ktor.network.selector.Selectable
import io.ktor.network.selector.SelectorManager
import kotlin.concurrent.Volatile
import kotlin.time.Duration.Companion.seconds
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.IntVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.convert
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.sizeOf
import kotlinx.cinterop.toKString
import kotlinx.cinterop.value
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.yield
import kotlinx.io.IOException
import platform.posix.EAGAIN
import platform.posix.EINTR
import platform.posix.EWOULDBLOCK
import platform.posix.FD_SETSIZE
import platform.posix.F_SETFL
import platform.posix.O_NONBLOCK
import platform.posix.close
import platform.posix.errno
import platform.posix.fcntl
import platform.posix.setsockopt
import platform.posix.socket
import platform.posix.strerror

/**
 * A non-blocking socket of the operating system that waits for its events on a ktor [selector].
 *
 * kcoap makes the socket calls of the native targets itself, and takes only the waiting from ktor, because
 * ktor-network 3.6.1's own native sockets do not hold up (`UpstreamKtorNativeSocketsTest` pins both):
 * - They leave an IPv6 address out of the `sockaddr_in6` they build, so every bind, connect and send with one
 *   goes to `::`: a connection meant for another host opens to this one, and a listener on `::1` listens on
 *   every interface.
 * - Their datagram socket takes the 0 that recvfrom returns for an empty datagram for a closed socket and stops
 *   receiving, so one such datagram, from anybody, ends it.
 */
internal class PosixSocket private constructor(
    override val descriptor: Int,
    private val selector: SelectorManager,
) : Selectable {
    /** Guards [isClosed], [waits] and every use of [descriptor]; held only for calls that do not block. */
    private val lock = Mutex()

    /** The last wait for each interest. Guarded by [lock]. */
    private val waits = mutableMapOf<SelectInterest, Deferred<Unit>>()

    /** Where [waits] run: they outlive the callers, and end when the socket is ready or the selector releases it. */
    private val waiting = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)

    /** Read without the lock only after a call has failed, to tell why. */
    @Volatile
    var isClosed: Boolean = false
        private set

    /**
     * The result of [attempt], which returns null while its system call would block and is then repeated once the
     * socket is ready for [interest].
     *
     * The calls run under the lock, and so does the registration with the selector: once [close] has had the lock,
     * no call uses the descriptor any more, whose number the next socket of the process gets, and every wait is one
     * that the selector ends when it releases the descriptor.
     */
    suspend fun <T : Any> whenReady(interest: SelectInterest, attempt: (descriptor: Int) -> T?): T {
        while (true) {
            // Data that never runs out must not keep the dispatcher's thread from the coroutines that process it.
            yield()
            whileOpen { attempt(descriptor) }?.let { return it }
            whileOpen { waitFor(interest) }.await()
        }
    }

    /**
     * The one wait for [interest], which whoever needs it joins. ktor's selector keeps a wait whose coroutine was
     * cancelled until the socket is ready or closed, so a wait of each caller's own would leave one behind for every
     * timeout on a socket where nothing arrives, and the selector goes through all of them in each turn.
     */
    private fun waitFor(interest: SelectInterest): Deferred<Unit> =
        waits[interest]?.takeIf { it.isActive }
            // Undispatched, so that it has registered when the lock is released.
            ?: waiting.async(start = CoroutineStart.UNDISPATCHED) { selector.select(this@PosixSocket, interest) }
                .also { waits[interest] = it }

    private suspend inline fun <T> whileOpen(action: () -> T): T = lock.withLock {
        if (isClosed) throw IOException("The socket is closed")
        action()
    }

    /**
     * Closes the socket and waits until the descriptor is released, so its port is free when this returns. The
     * selector releases it, between two of its calls of pselect.
     */
    suspend fun close(beforeClosing: (descriptor: Int) -> Unit = {}): Unit = withContext(NonCancellable) {
        lock.withLock {
            if (isClosed) return@withContext
            isClosed = true
            beforeClosing(descriptor)
        }
        withTimeoutOrNull(RELEASE_TIMEOUT) {
            launch(start = CoroutineStart.UNDISPATCHED) {
                try {
                    selector.select(this@PosixSocket, SelectInterest.CLOSE)
                } catch (_: IOException) {
                    // The selector is closed; notifyClosed then closes the descriptor itself.
                }
            }
            selector.notifyClosed(this@PosixSocket)
        }
    }

    override fun toString(): String = "PosixSocket($descriptor)"

    companion object {
        /** Only a selector that no longer runs, because the application stopped its dispatcher, takes longer. */
        private val RELEASE_TIMEOUT = 1.seconds

        fun open(family: Int, type: Int, selector: SelectorManager): PosixSocket {
            val descriptor = socket(family, type, 0)
            if (descriptor < 0) throw socketError("socket")
            return adopt(descriptor, selector)
        }

        /**
         * The socket of a [descriptor] that nothing else uses. Closes it if it cannot be used.
         *
         * ktor's selector waits with pselect, whose sets hold the descriptors below [FD_SETSIZE] only; given a
         * greater one, it fails with an exception that nobody catches and that ends the process.
         */
        fun adopt(descriptor: Int, selector: SelectorManager): PosixSocket {
            val error = when {
                descriptor >= FD_SETSIZE -> DescriptorLimitException(descriptor)
                fcntl(descriptor, F_SETFL, O_NONBLOCK) != 0 -> socketError("fcntl")
                !withoutSigpipe(descriptor) -> socketError("setsockopt")
                else -> null
            }
            if (error != null) {
                close(descriptor)
                throw error
            }
            return PosixSocket(descriptor, selector)
        }
    }
}

/** The process has so many descriptors open that a new socket's is out of the selector's reach. */
internal class DescriptorLimitException(descriptor: Int) : IOException(
    "Too many open sockets and files: descriptor $descriptor, and ktor's selector serves only those below $FD_SETSIZE on native targets",
)

/** This result of a system call; null when the call would block, or was interrupted, and is to be repeated. */
internal fun Long.orWouldBlock(call: String, error: Int = errno): Long? = when {
    this >= 0 -> this
    error == EAGAIN || error == EWOULDBLOCK || error == EINTR -> null
    else -> throw socketError(call, error)
}

/** The exception for [error], by default the one of the last system call. */
internal fun socketError(call: String, error: Int = errno): IOException =
    IOException("$call: ${strerror(error)?.toKString()} (errno $error)")

internal fun setOption(descriptor: Int, level: Int, name: Int, value: Int): Int = memScoped {
    val option = alloc<IntVar> { this.value = value }
    setsockopt(descriptor, level, name, option.ptr, sizeOf<IntVar>().convert())
}

/**
 * Makes a write to a connection the peer has closed fail instead of ending the process with SIGPIPE, on a system
 * where that is an option of the socket. False when the system refuses, as Darwin does once the peer has reset the
 * connection; such a socket must not be used.
 */
internal expect fun withoutSigpipe(descriptor: Int): Boolean

/** The flags of `send`, for the same purpose where it is an option of the call. */
internal expect val SEND_FLAGS: Int
