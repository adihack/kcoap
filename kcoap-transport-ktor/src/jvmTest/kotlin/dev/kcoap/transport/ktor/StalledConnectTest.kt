package dev.kcoap.transport.ktor

import dev.kcoap.transport.Endpoint
import io.ktor.network.selector.SelectorManager
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import kotlin.test.Test
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import org.junit.jupiter.api.Assumptions.assumeTrue

class StalledConnectTest {
    /** ktor ends the waiting connect with a CancellationException, which is not the caller's. */
    @Test
    fun closingTheSelectorFailsAConnectThatWaits() = real {
        ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { full ->
            val waiting = List(8) { Socket() }
            try {
                // A system whose queue of connections is full leaves the next one without an answer, but Windows refuses it.
                assumeTrue(waiting.any { it.stalls(full) }, "this system answers whoever connects")
                val selector = SelectorManager(Dispatchers.IO)
                coroutineScope {
                    val connecting = async(start = CoroutineStart.UNDISPATCHED) {
                        failureOf { KtorTcpConnector(selector).connect(Endpoint.Tcp("127.0.0.1", full.localPort)) }
                    }
                    delay(0.2.seconds)
                    selector.close()
                    withTimeout(5.seconds) { connecting.await() }
                }
            } finally {
                waiting.forEach { it.close() }
            }
        }
    }

    private fun Socket.stalls(server: ServerSocket): Boolean = try {
        connect(InetSocketAddress(server.inetAddress, server.localPort), 200)
        false
    } catch (e: SocketTimeoutException) {
        true
    } catch (e: ConnectException) {
        false
    }
}
