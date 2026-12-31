package dev.kcoap.sample.kmp

import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.transport.ktor.websocket.KtorWebSocketConnector
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

class TourTest {
    /** CoAP, EDHOC and OSCORE with the platform's cryptography, on every target. */
    @Test
    fun everyProtocolInMemory() = inRealTime { scope ->
        val network = InMemoryNetwork(scope)
        val tour = Tour.create()
        val transport = network.attach()
        val server = tour.serve(transport, scope)
        try {
            val address = "coap://127.0.0.1:${transport.localEndpoint.port}"
            assertEquals(Tour.EXPECTED, tour.read(network.attach(), address, scope))
        } finally {
            server.close()
        }
    }

    /** The WebSocket client with the platform's own engine; SocketTourTest connects it where a server can run. */
    @Test
    fun aWebSocketConnectorOnThePlatformsEngine() {
        assertTrue(KtorWebSocketConnector().toString().isNotEmpty())
    }
}

/** Runs [test] on the real clock: under virtual time a request would time out while WebCrypto works. */
fun inRealTime(test: suspend (CoroutineScope) -> Unit) = runTest {
    withContext(Dispatchers.Default) {
        val scope = CoroutineScope(Dispatchers.Default + Job())
        try {
            withTimeout(30.seconds) { test(scope) }
        } finally {
            scope.cancel()
        }
    }
}
