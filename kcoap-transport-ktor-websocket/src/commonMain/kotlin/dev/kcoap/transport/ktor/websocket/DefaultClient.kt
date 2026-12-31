package dev.kcoap.transport.ktor.websocket

import io.ktor.client.HttpClient
import io.ktor.client.plugins.websocket.WebSockets

/**
 * The client behind `KtorWebSocketConnector()`: the WebSockets plugin with no ping interval (RFC 8323
 * §4.4), on an engine named for each platform rather than found by ktor's lookup. On native, ktor uses
 * whichever linked engine registered first, so an Apple app that also links ktor-client-cio for its own
 * HTTP calls could otherwise end up on BSD sockets instead of URLSession.
 *
 * | Platform | Engine |
 * |---|---|
 * | JVM, Linux | CIO |
 * | iOS, macOS | Darwin (URLSession: brings up the cellular radio, honours VPN On Demand) |
 * | `js`, `wasmJs` | Js (the browser's or Node.js's WebSocket) |
 */
internal expect fun defaultClient(): HttpClient

/**
 * What [defaultClient] sets on the WebSockets plugin, whose own defaults have no limit, except on the web, where the
 * runtime has the say: no frame above [DEFAULT_MAX_FRAME_SIZE] until the endpoint says how large a message it takes
 * ([KtorWebSocketConnection.limitMessageSize]), and short frame queues, so that a side that does not read holds up the
 * other instead of filling the heap.
 */
internal fun WebSockets.Config.limitFrames() {
    maxFrameSize = DEFAULT_MAX_FRAME_SIZE
    channels {
        incoming = bounded(FRAME_QUEUE_CAPACITY)
        outgoing = bounded(FRAME_QUEUE_CAPACITY)
    }
}

/** 1 MiB, as `KtorWebSocketListener.start` has it: far above the default Max-Message-Size. */
internal const val DEFAULT_MAX_FRAME_SIZE: Long = 1L shl 20

/**
 * ktor has a queue of this length in each of two or three layers, for each direction; each holds frames of up to the
 * frame limit. Its JVM writer has room for 1024 frames more, which [KtorWebSocketConnection.send] keeps from filling up.
 */
internal const val FRAME_QUEUE_CAPACITY: Int = 8

/**
 * Whether [defaultClient] authenticates a `wss` server as `coaps+ws` needs it (RFC 8323 §9.2, RFC 6455 §4.1):
 * a chain valid under the platform's trust store that names the URI's host (RFC 9525 §6). Only then does
 * `KtorWebSocketConnector()` list `coaps+ws`, the connector's word that it runs TLS for it.
 *
 * - JVM and Android: false. CIO's TLS, ktor-network-tls, does not check names as RFC 9525 §6 requires.
 * - Linux: false. CIO has no TLS on Linux native.
 * - iOS and macOS: true. URLSession checks the chain against the system's trust store, and the host name.
 * - `js` and `wasmJs`: true. The browser's or Node.js's own `wss` does.
 */
internal expect val defaultClientAuthenticatesServers: Boolean

/**
 * What [KtorWebSocketConnector.connect] fails with when the engine failed with [cause]: [cause] itself, except in a
 * browser, whose error has no text that would help anybody.
 */
internal expect fun openingFailure(cause: Throwable): Throwable
