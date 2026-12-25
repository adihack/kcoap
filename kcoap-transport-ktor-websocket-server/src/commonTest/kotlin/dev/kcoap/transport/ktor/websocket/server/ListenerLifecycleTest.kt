package dev.kcoap.transport.ktor.websocket.server

import io.ktor.events.Events
import io.ktor.network.selector.SelectorManager
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.network.sockets.aSocket
import io.ktor.network.sockets.openReadChannel
import io.ktor.network.sockets.openWriteChannel
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationEnvironment
import io.ktor.server.cio.CIO
import io.ktor.server.cio.CIOApplicationEngine
import io.ktor.server.engine.ApplicationEngine
import io.ktor.server.engine.ApplicationEngineFactory
import io.ktor.server.engine.EngineConnectorConfig
import io.ktor.utils.io.readLine
import io.ktor.utils.io.writeStringUtf8
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException

/** A server that [KtorWebSocketListener.start] runs has no other owner, so whoever is cancelled must not leave it behind. */
class ListenerLifecycleTest {
    @Test
    fun aListenerClosedByACancelledCoroutineFreesItsPort() = onSockets { selector ->
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        val job = launch {
            try {
                awaitCancellation()
            } finally {
                listener.close()
            }
        }
        // Once it waits: a coroutine cancelled before it starts runs no finally.
        assertNull(withTimeoutOrNull(50.milliseconds) { job.join() })
        job.cancelAndJoin()
        assertFalse(selector.reaches(listener.port), "the server still runs")
    }

    /** A client that does not answer its Close frame holds close() up for longer than this caller waits. */
    @Test
    fun aCloseThatIsCancelledHalfWayFreesThePortToo() = onSockets { selector ->
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        aSocket(selector).tcp().connect(InetSocketAddress("127.0.0.1", listener.port)).use { socket ->
            val output = socket.openWriteChannel()
            output.writeStringUtf8(HANDSHAKE)
            output.flush()
            val input = socket.openReadChannel()
            while (!input.readLine().isNullOrEmpty()) Unit
            withTimeoutOrNull(100.milliseconds) { listener.close() }
        }
        assertFalse(selector.reaches(listener.port), "the server still runs")
    }

    /** The engine has the port and start() has not returned yet, so its caller has no listener to close. */
    @Test
    fun aStartThatIsCancelledLeavesNoServerBehind() = onSockets { selector ->
        val engine = StuckEngine()
        val start = launch { KtorWebSocketListener.start(engine, "127.0.0.1", 0) }
        val port = engine.port.await()
        assertTrue(selector.reaches(port))
        start.cancelAndJoin()
        assertTrue(start.isCancelled)
        assertFalse(selector.reaches(port), "the server still runs")
    }

    @Test
    fun aPortThatIsTakenIsAnIOExceptionThatNamesIt() = onSockets {
        val first = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        try {
            val failure = assertFailsWith<IOException> { KtorWebSocketListener.start(CIO, "127.0.0.1", first.port) }
            assertContains(failure.message.orEmpty(), "127.0.0.1:${first.port}")
        } finally {
            first.close()
        }
    }

    @Test
    fun soIsAHostWithoutAnAddress() = onSockets {
        val failure = assertFailsWith<IOException> { KtorWebSocketListener.start(CIO, "host.invalid", 0) }
        assertContains(failure.message.orEmpty(), "host.invalid")
    }

    /** CIO, but nobody ever hears where it listens, except [port]. */
    private class StuckEngine : ApplicationEngineFactory<ApplicationEngine, CIOApplicationEngine.Configuration> {
        val port = CompletableDeferred<Int>()

        override fun configuration(configure: CIOApplicationEngine.Configuration.() -> Unit) =
            CIO.configuration(configure)

        override fun create(
            environment: ApplicationEnvironment,
            monitor: Events,
            developmentMode: Boolean,
            configuration: CIOApplicationEngine.Configuration,
            applicationProvider: () -> Application,
        ): ApplicationEngine {
            val engine = CIO.create(environment, monitor, developmentMode, configuration, applicationProvider)
            return object : ApplicationEngine by engine {
                override suspend fun resolvedConnectors(): List<EngineConnectorConfig> {
                    port.complete(engine.resolvedConnectors().first().port)
                    awaitCancellation()
                }
            }
        }
    }

    private fun onSockets(block: suspend CoroutineScope.(SelectorManager) -> Unit): Unit = runBlocking(Dispatchers.IO) {
        withTimeout(20.seconds) { SelectorManager(Dispatchers.IO).use { block(it) } }
    }

    private suspend fun SelectorManager.reaches(port: Int): Boolean = try {
        aSocket(this).tcp().connect(InetSocketAddress("127.0.0.1", port)).close()
        true
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        false
    }

    private val KtorWebSocketListener.port: Int
        get() = localEndpoint!!.uri.substringAfter("127.0.0.1:").substringBefore('/').toInt()

    private companion object {
        val HANDSHAKE = listOf(
            "GET /.well-known/coap HTTP/1.1",
            "Host: 127.0.0.1",
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
            "Sec-WebSocket-Protocol: coap",
        ).joinToString("\r\n", postfix = "\r\n\r\n")
    }
}
