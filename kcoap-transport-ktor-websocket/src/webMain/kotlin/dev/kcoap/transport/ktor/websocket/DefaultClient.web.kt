package dev.kcoap.transport.ktor.websocket

import io.ktor.client.HttpClient
import io.ktor.client.engine.js.Js
import io.ktor.client.plugins.websocket.WebSocketException
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.util.PlatformUtils

// The runtime hands over each message whole and in a callback, which cannot wait for room in a queue, and takes no frame
// limit: ktor's Js engine throws when it is given one. What this side sends goes through the queue at once, since the
// engine does not look at what the runtime still holds (`bufferedAmount`).
internal actual fun defaultClient(): HttpClient = HttpClient(Js) {
    install(WebSockets) { channels { outgoing = bounded(FRAME_QUEUE_CAPACITY) } }
}

// The browser's wss, and Node.js's, validate the chain and the host name; kcoap cannot weaken either.
internal actual val defaultClientAuthenticatesServers: Boolean = true

// ktor's message is the browser's event as JSON, with `isTrusted` for its only content: the browser does not tell a page
// what became of the handshake, or the page could explore the network behind it. Node.js has a reason, which stays.
internal actual fun openingFailure(cause: Throwable): Throwable =
    if (!PlatformUtils.IS_BROWSER) {
        cause
    } else {
        WebSocketException(
            "the browser does not say why. Either nothing answers there, the certificate is not trusted, or the " +
                "server refuses the subprotocol coap or the origin of this page (allowedOrigins of a " +
                "KtorWebSocketListener, whose log names it)",
            cause,
        )
    }
