package dev.kcoap.transport.ktor.websocket

import io.ktor.client.HttpClient
import io.ktor.client.engine.js.Js
import io.ktor.client.plugins.websocket.WebSockets

// The runtime hands over each message whole and in a callback, which cannot wait for room in a queue, and takes no frame
// limit: ktor's Js engine throws when it is given one. Only what this side sends can be bounded.
internal actual fun defaultClient(): HttpClient = HttpClient(Js) {
    install(WebSockets) { channels { outgoing = bounded(FRAME_QUEUE_CAPACITY) } }
}

// The browser's wss, and Node.js's, validate the chain and the host name; kcoap cannot weaken either.
internal actual val defaultClientAuthenticatesServers: Boolean = true
