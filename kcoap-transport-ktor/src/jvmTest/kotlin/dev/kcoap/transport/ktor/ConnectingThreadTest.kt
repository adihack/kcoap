package dev.kcoap.transport.ktor

import dev.kcoap.transport.Connector
import dev.kcoap.transport.Endpoint
import io.ktor.network.selector.SelectorManager
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.channels.spi.SelectorProvider
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext

/**
 * An app often has its endpoint on the main thread, where Android refuses every connect with a
 * `NetworkOnMainThreadException`, also one that does not wait (samples/android-consumer/device-tests has it on a device).
 */
class ConnectingThreadTest {
    /** ktor asks the selector's provider for the channel in the call that then connects it. */
    private class Watched(private val selector: SelectorManager) : SelectorManager by selector {
        val threads = CopyOnWriteArrayList<Thread>()
        override val provider: SelectorProvider
            get() = selector.provider.also { threads += Thread.currentThread() }
    }

    private fun connecting(connectorOn: (SelectorManager) -> Connector, usesTls: Boolean) = real {
        ServerSocket(0, 50, InetAddress.getByName("127.0.0.1")).use { server ->
            // A TLS client gets nothing but an end.
            thread(isDaemon = true) { runCatching { while (true) server.accept().close() } }
            Watched(SelectorManager(Dispatchers.IO)).use { selector ->
                Executors.newSingleThreadExecutor().asCoroutineDispatcher().use { main ->
                    withContext(main) {
                        val caller = Thread.currentThread()
                        val peer = Endpoint.Tcp("127.0.0.1", server.localPort, usesTls)
                        runCatching { connectorOn(selector).connect(peer).close() }
                        assertNotEquals(caller, selector.threads.single())
                        assertEquals(caller, Thread.currentThread())
                    }
                }
            }
        }
    }

    @Test
    fun aTcpConnectorConnectsOnAnotherThreadThanTheCallers() = connecting({ KtorTcpConnector(it) }, usesTls = false)

    @Test
    fun aTlsConnectorConnectsOnAnotherThreadThanTheCallers() =
        connecting({ KtorTlsConnector(clientConfig(TlsTrust.Platform), it) }, usesTls = true)

    /** The connection is there and on its way back to the caller when that is cancelled: nobody else can close it. */
    @Test
    fun aConnectionThatComesTooLateIsClosed() = real {
        ServerSocket(0, 50, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 10_000
            val selector = SelectorManager(Dispatchers.IO)
            Executors.newSingleThreadExecutor().asCoroutineDispatcher().use { main ->
                // As often as it takes: a connection that is there before the caller waits for it is the caller's.
                val accepted = withContext(main) {
                    var late: Socket? = null
                    while (late == null) late = connectTooLate(server, selector)
                    late
                }
                accepted.soTimeout = 10_000
                assertEquals(-1, accepted.getInputStream().read())
                accepted.close()
            }
            selector.close()
        }
    }

    /** What [server] accepted from a caller that was cancelled before it had the connection; null if it had it by then. */
    private suspend fun connectTooLate(server: ServerSocket, selector: SelectorManager): Socket? = coroutineScope {
        val connecting = async(start = CoroutineStart.UNDISPATCHED) {
            KtorTcpConnector(selector).connect(Endpoint.Tcp("127.0.0.1", server.localPort))
        }
        // The caller's thread is busy until the connection is there and waits for it.
        val accepted = server.accept()
        Thread.sleep(300)
        if (!connecting.isCompleted) return@coroutineScope accepted.also { connecting.cancel() }
        accepted.close()
        connecting.await().close()
        null
    }
}
