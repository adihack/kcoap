package dev.kcoap.devicetests

import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout

/** Runs a test on real sockets and real time; one that hangs fails after 30 seconds. */
internal fun real(block: suspend CoroutineScope.() -> Unit) {
    runBlocking(Dispatchers.IO) { withTimeout(30.seconds) { block() } }
}
