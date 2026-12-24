package dev.kcoap.transport.ktor

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/** Where connections close: it outlives the endpoint, and whoever else, that closes them. */
internal val CLOSES = CoroutineScope(SupervisorJob() + Dispatchers.IO)

/**
 * The end of a connection, [close]: it begins with the first [await] and goes on when that caller leaves. What it throws
 * is dropped, since nobody can do anything about it, and an exception that nobody catches ends an Android application.
 */
internal class Closing(private val close: suspend () -> Unit) {
    private val job: Job by lazy {
        CLOSES.launch {
            try {
                close()
            } catch (e: Exception) {
                // [close] has a `finally` for what must happen in any case.
            }
        }
    }

    /** Returns when the connection is closed, or at once in a coroutine that is cancelled. */
    suspend fun await() {
        try {
            job.join()
        } catch (e: CancellationException) {
            // The rest of the caller's clean-up has to run. It meets its cancellation where it next waits.
        }
    }
}
