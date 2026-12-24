package dev.kcoap.transport.ktor

import dev.kcoap.transport.ByteStreamConnection
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** `ConnectionListener.close`: it stops accepting, and connections already accepted stay open. */
class ListenerCloseTest {
    private fun accepted(block: suspend (KtorTcpListener, client: ByteStreamConnection, server: ByteStreamConnection) -> Unit) = real {
        val listener = KtorTcpListener.bind("127.0.0.1")
        val connector = KtorTcpConnector()
        try {
            val client = assertIs<ByteStreamConnection>(connector.connect(listener.localEndpoint))
            block(listener, client, assertIs<ByteStreamConnection>(listener.accept()))
        } finally {
            listener.close()
            connector.close()
        }
    }

    @Test
    fun acceptedConnectionsStayOpen() = accepted { listener, client, server ->
        listener.close()
        assertNull(listener.accept())
        delay(0.2.seconds)
        coroutineScope {
            // Has to wait, which takes the selector.
            val request = async(start = CoroutineStart.UNDISPATCHED) { server.readExactly(1) }
            delay(0.1.seconds)
            client.write(byteArrayOf(1))
            assertContentEquals(byteArrayOf(1), request.await())
        }
        server.write(byteArrayOf(2, 3))
        assertContentEquals(byteArrayOf(2, 3), client.readExactly(2))
        server.close()
        assertEquals(-1, client.read(ByteArray(1), 0, 1))
        client.close()
    }

    /** What a server's endpoint does when it closes: the last responses and the Release must not be lost. */
    @Test
    fun whatAnAcceptedConnectionHasWrittenArrives() = accepted { listener, client, server ->
        val data = ByteArray(8_000_000) { (it * 31).toByte() }
        coroutineScope {
            launch {
                server.write(data)
                server.close()
                listener.close()
            }
            // Slower than the server, so that much is still on its way when both are closed.
            delay(0.3.seconds)
            assertContentEquals(data, client.readExactly(data.size))
            assertEquals(-1, client.read(ByteArray(1), 0, 1))
        }
        client.close()
    }

    @Test
    fun anAcceptThatWaitsEndsWithTheListener() = real {
        val listener = KtorTcpListener.bind("127.0.0.1")
        coroutineScope {
            val waiting = async { listener.accept() }
            delay(0.1.seconds)
            listener.close()
            assertNull(waiting.await())
        }
    }
}
