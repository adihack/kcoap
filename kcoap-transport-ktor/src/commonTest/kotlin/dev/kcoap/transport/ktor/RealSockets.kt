package dev.kcoap.transport.ktor

import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/** Runs a test on real sockets and real time; one that hangs fails after 20 seconds. */
internal fun real(block: suspend () -> Unit) {
    runBlocking(Dispatchers.IO) { withTimeout(20.seconds) { block() } }
}
