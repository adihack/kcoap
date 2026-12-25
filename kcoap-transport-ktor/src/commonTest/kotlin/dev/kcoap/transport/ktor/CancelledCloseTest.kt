package dev.kcoap.transport.ktor

import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch

/** `finally { transport.close() }` runs in a coroutine that is often cancelled already. */
class CancelledCloseTest {
    /** The last thing a transport does when it closes is to say so, after its selector. */
    private val messages = Channel<String>(Channel.UNLIMITED)
    private val loggerFactory = LogConfig.Builder().apply {
        level = LogLevel.INFO
        sink = LogSink { messages.trySend(it.message) }
    }.build().let { log -> LoggerFactory { log } }

    private suspend fun closeWhenCancelled(close: suspend () -> Unit) = coroutineScope {
        launch(start = CoroutineStart.UNDISPATCHED) {
            try {
                awaitCancellation()
            } finally {
                close()
            }
        }.cancelAndJoin()
    }

    @Test
    fun aCancelledCoroutineClosesAUdpTransportAndItsSelector() = real {
        val transport = KtorUdpTransport.bind("127.0.0.1", loggerFactory = loggerFactory)
        closeWhenCancelled { transport.close() }
        val endpoint = transport.localEndpoint
        assertEquals(listOf("Bound UDP socket $endpoint", "Closed UDP socket $endpoint"), List(2) { messages.tryReceive().getOrNull() })
        KtorUdpTransport.bind("127.0.0.1", endpoint.port).close()
    }

    @Test
    fun aCancelledCoroutineClosesATcpListenerAndItsSelector() = real {
        val listener = KtorTcpListener.bind("127.0.0.1", loggerFactory = loggerFactory)
        closeWhenCancelled { listener.close() }
        val endpoint = listener.localEndpoint
        assertEquals(listOf("Listening for TCP on $endpoint", "Closed TCP listener $endpoint"), List(2) { messages.tryReceive().getOrNull() })
        KtorTcpListener.bind("127.0.0.1", endpoint.port).close()
    }
}
