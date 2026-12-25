package dev.kcoap.transport.ktor.websocket

import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.plugins.websocket.WebSockets

internal actual fun defaultClient(): HttpClient = HttpClient(CIO) { install(WebSockets) { limitFrames() } }

// ktor-network-tls 3.6.3 does not check names as RFC 9525 §6 requires (CioWebSocketNameCheckTest in
// kcoap-transport-ktor), so CIO does not authenticate a coaps+ws server here.
internal actual val defaultClientAuthenticatesServers: Boolean = false

internal actual fun openingFailure(cause: Throwable): Throwable = cause
