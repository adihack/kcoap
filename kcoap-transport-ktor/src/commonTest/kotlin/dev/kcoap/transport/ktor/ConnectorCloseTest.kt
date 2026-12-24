package dev.kcoap.transport.ktor

import dev.kcoap.transport.ByteStreamConnection
import io.ktor.network.selector.SelectorManager
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout

/** `Connector.close`: what the connector holds is released, and open connections stay open. */
class ConnectorCloseTest {
    /** Runs [block] with a connector and both ends of a connection it opened. */
    private fun connected(block: suspend (KtorTcpConnector, client: ByteStreamConnection, server: ByteStreamConnection) -> Unit) = real {
        val listener = KtorTcpListener.bind("127.0.0.1")
        val connector = KtorTcpConnector()
        try {
            val client = assertIs<ByteStreamConnection>(connector.connect(listener.localEndpoint))
            block(connector, client, assertIs<ByteStreamConnection>(listener.accept()))
        } finally {
            listener.close()
        }
    }

    @Test
    fun openConnectionsStayOpen() = connected { connector, client, server ->
        connector.close()
        delay(0.2.seconds)
        client.write(byteArrayOf(1, 2, 3))
        assertContentEquals(byteArrayOf(1, 2, 3), server.readExactly(3))
        coroutineScope {
            // Has to wait, which takes the selector.
            val answer = async(start = CoroutineStart.UNDISPATCHED) { client.readExactly(1) }
            delay(0.1.seconds)
            server.write(byteArrayOf(4))
            assertContentEquals(byteArrayOf(4), answer.await())
        }
        client.close()
        assertEquals(-1, server.read(ByteArray(1), 0, 1))
        server.close()
    }

    /** What a client's endpoint does when it closes: the last request and the Release must not be lost. */
    @Test
    fun whatAConnectionHasWrittenArrives() = connected { connector, client, server ->
        val data = ByteArray(8_000_000) { (it * 31).toByte() }
        coroutineScope {
            launch {
                client.write(data)
                client.close()
                connector.close()
            }
            // Slower than the client, so that much is still on its way when both are closed.
            delay(0.3.seconds)
            assertContentEquals(data, server.readExactly(data.size))
            assertEquals(-1, server.read(ByteArray(1), 0, 1))
        }
        server.close()
    }

    /** Else one such peer would keep the selector, and on the JVM its thread, for as long as TCP itself does. */
    @Test
    fun aPeerThatDoesNotReadHoldsTheSelectorForSecondsOnly() = real {
        val selector = SelectorManager(Dispatchers.IO)
        val listener = KtorTcpListener.bind("127.0.0.1", selector = selector)
        try {
            val released = CompletableDeferred<Unit>()
            val address = SocketAddress(IpAddress.parse("127.0.0.1")!!, listener.localEndpoint.port)
            val connection = connectTcp(address, listener.localEndpoint, selector) { released.complete(Unit) }
            coroutineScope {
                val writing = launch { runCatching { repeat(20) { connection.write(ByteArray(1_000_000)) } } }
                delay(0.3.seconds)
                assertTrue(writing.isActive, "the peer does not read")
                assertFalse(released.isCompleted)
                val closing = launch { connection.close() }
                withTimeout(10.seconds) { released.await() }
                // Which on the JVM is what ends the two.
                selector.close()
                withTimeout(5.seconds) { joinAll(writing, closing) }
            }
        } finally {
            listener.close()
            selector.close()
        }
    }

    @Test
    fun withoutConnectionsNothingIsLeftOpen() = connected { connector, client, server ->
        client.close()
        server.close()
        connector.close()
        connector.close()
        // On the JVM a closed connection lets go of the selector a moment later.
        eventually { assertFailsWith<Exception> { connector.connect(client.remote).close() } }
    }
}
