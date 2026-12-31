package dev.kcoap.sample.kmp

import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.transport.ktor.KtorUdpTransport
import dev.kcoap.transport.ktor.websocket.KtorWebSocketConnector
import dev.kcoap.transport.ktor.websocket.server.KtorWebSocketListener
import io.ktor.server.cio.CIO
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/** The targets that have sockets of their own: the JVM, Linux, macOS and iOS. */
class SocketTourTest {
    /** The whole tour over UDP on the loopback interface. */
    @Test
    fun everyProtocolOverUdp() = inRealTime { scope ->
        val tour = Tour.create()
        val transport = KtorUdpTransport.bind("127.0.0.1")
        val server = tour.serve(transport, scope)
        try {
            val address = "coap://127.0.0.1:${transport.localEndpoint.port}"
            assertEquals(Tour.EXPECTED, tour.read(KtorUdpTransport.bind(), address, scope))
        } finally {
            server.close()
        }
    }

    /** CoAP over WebSockets (RFC 8323): the client's platform engine against ktor's server. */
    @Test
    fun aRequestOverWebSockets() = inRealTime { scope ->
        val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
        val server = CoapServer(listOf(listener), scope) {
            resource("hello") { get { CoapResponse.content("Hello") } }
        }
        val client = CoapClient(listOf(KtorWebSocketConnector()), scope)
        try {
            // ws://127.0.0.1:<port>/.well-known/coap, which is coap+ws://127.0.0.1:<port> in CoAP (RFC 8323 §8.3).
            val address = assertNotNull(listener.localEndpoint).uri.removePrefix("ws://").substringBefore('/')
            assertEquals("Hello", client.get("coap+ws://$address/hello").payloadAsText())
        } finally {
            client.close()
            server.close()
        }
    }
}
