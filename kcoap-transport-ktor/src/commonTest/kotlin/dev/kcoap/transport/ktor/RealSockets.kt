package dev.kcoap.transport.ktor

import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.Endpoint
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.io.IOException

/** Runs a test on real sockets and real time; one that hangs fails after 20 seconds. */
internal fun real(block: suspend () -> Unit) {
    runBlocking(Dispatchers.IO) { withTimeout(20.seconds) { block() } }
}

/** Reads until [count] bytes have come; fails if the stream ends before. */
internal suspend fun ByteStreamConnection.readExactly(count: Int): ByteArray {
    val buffer = ByteArray(count)
    var filled = 0
    while (filled < count) {
        val read = read(buffer, filled, count - filled)
        check(read > 0) { "end of stream after $filled bytes" }
        filled += read
    }
    return buffer
}

/** A link-local IPv6 address of this host with the index of its interface, or null if it has none. */
internal expect fun linkLocalAddress(): IpAddress?

/** Sends one datagram from a socket of the operating system, so ktor's sending cannot get in the way. */
internal expect fun sendRawDatagram(to: Endpoint.Udp, bytes: ByteArray)

/** The most bytes the operating system sends in one datagram with its default settings. */
internal expect val LARGEST_DATAGRAM: Int

/** A blocking TCP client on the operating system's own calls, for what kcoap's connections do not do to a peer. */
internal interface RawTcpClient {
    fun send(bytes: ByteArray)

    /** Reads up to [count] bytes; fewer when the stream ends. */
    fun receive(count: Int): ByteArray

    /** Sends the end of the stream and keeps receiving. */
    fun shutdownOutput()

    /** Closes with a reset (RFC 9293 §3.10.4) instead of the end of the stream. */
    fun reset()

    fun close()
}

internal expect fun connectRaw(to: Endpoint.Tcp): RawTcpClient

/** Whether ::1 refuses [port]. Another program of this machine may have it there while a test has it on 127.0.0.1. */
internal suspend fun ipv6Refuses(port: Int): Boolean {
    val connector = KtorTcpConnector()
    return try {
        connector.connect(Endpoint.Tcp("::1", port)).close()
        false
    } catch (e: IOException) {
        true
    } finally {
        connector.close()
    }
}

/**
 * How [block] fails, which must be with an IOException, and not with a CancellationException: the coroutines of an
 * endpoint take one for their own end and stop without a word.
 */
internal suspend fun failureOf(block: suspend () -> Unit): IOException = assertFailsWith<IOException> { block() }

/** Repeats [assertion] until it holds, for what another thread does a moment later. */
internal suspend fun eventually(assertion: suspend () -> Unit) {
    while (true) {
        try {
            return assertion()
        } catch (e: AssertionError) {
            // Until the test's own time is up, which then reports where it waited.
            delay(10.milliseconds)
        }
    }
}
