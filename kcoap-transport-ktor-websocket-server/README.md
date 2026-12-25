# kcoap-transport-ktor-websocket-server

The WebSocket server transport for `coap+ws` (RFC 8323 §4) on the ktor server, in common code, and for
`coaps+ws` where the application's ktor engine runs the TLS; kcoap brings no TLS of its own for WebSockets
([ADR 0010](../docs/adr/0010-server-side-tls.md)), only for `coaps+tcp` on the JVM (`KtorTlsListener` in
`kcoap-transport-ktor`). It runs on the JVM and the native targets (the SOCKETS tier): a browser cannot accept
connections, and reaches a CoAP server as a client through `kcoap-transport-ktor-websocket`.

- `KtorWebSocketListener`: a `ConnectionListener` for the CoAP server. It serves `/.well-known/coap`
  and answers only clients that ask for the subprotocol `coap` (§4.1, §8.3). Each peer is an
  `Endpoint.WebSocket` named after the scheme and the client's address.
  - `KtorWebSocketListener.start(engineFactory, host, port)` runs a standalone server on the ktor engine
    you pass, with WebSocket pings off (§4.4) and bounded frames and frame queues. On the native targets it takes no
    IPv6 address but `::`, since ktor's engine would listen on every interface instead.
  - In an application that runs its own ktor server, create a `KtorWebSocketListener()` and mount it with
    `routing { coapOverWebSockets(listener) }`. ktor's WebSockets plugin has no limits by default, so install it
    with `maxFrameSize = KtorWebSocketListener.DEFAULT_MAX_FRAME_SIZE` and `channels { incoming = bounded(8);
    outgoing = bounded(8) }`; the listener logs a warning without them. TLS (`coaps+ws`) is then the
    application's connector; pass `CoapScheme.COAPS_WS` so peers are named `wss://`. Such a listener says its
    connections run TLS (RFC 8323 §9.2), so it closes a session that reached it on a plain connector (the
    request's `local.scheme` neither `https` nor `wss`) with 1008 and never accepts it: mounted on an engine
    with both a plain and a TLS connector, it serves only the TLS one. Behind a TLS-terminating proxy keep
    `coap+ws` ([ADR 0010](../docs/adr/0010-server-side-tls.md)).

## Web pages

**Binding to 127.0.0.1 does not keep web pages out,** and neither does a home network or a firewall. A page runs in a
browser that is inside, and a browser lets any page open a WebSocket to any server it reaches. What keeps them out is the
listener's look at the `Origin` header, which a browser sends with every handshake (RFC 6455 §10.2,
[ADR 0023](../docs/adr/0023-web-origins.md)). It answers with 403 unless the handshake has

| `Origin` | Accepted because |
|---|---|
| none | browsers always send one, so this is another client |
| an entry of `allowedOrigins` | the application says so |
| the request's own host and port, over `https` | the page is this server's own, or of the proxy in front of it |
| the request's own host and port, over `http`, where the host is an IP address or `localhost` | as above; not for a `coaps+ws` listener |

So a page that comes from the same ktor application or through the same reverse proxy needs nothing, and every other page
has to be listed, with the scheme, the host and the port that the browser shows:

```kotlin
KtorWebSocketListener.start(CIO, port = 8080, allowedOrigins = listOf("https://app.example", "http://localhost:3000"))
KtorWebSocketListener(allowedOrigins = listOf("https://app.example")) // for coapOverWebSockets in your own application
```

- **A page over `http` under a name** is listed even if it is this server's own (`http://gateway.local`). Without TLS a
  page of any server can look like it, by changing where its name leads (DNS rebinding).
- **Behind a reverse proxy,** pass the browser's `Host` header on (nginx: `proxy_set_header Host $http_host`), or list the
  page.
- **There is no wildcard,** and `null` cannot be listed, since every page can send it from a sandboxed frame.
- **When a page is refused,** the browser only says that the handshake failed. The listener logs the reason under
  `transport`, with the origin to list: the first time as a warning, then at DEBUG.
- **The check does not say who a client is.** Any other program connects without an `Origin`. Use OSCORE or EDHOC and an
  access policy for resources that are not for everybody.

## Closing and engines

Closing the listener leaves the WebSockets it accepted open; a server from `start` stops once the last of them
is closed, which a closing endpoint does first. Up to 128 WebSockets wait to be accepted; one more is closed
with 1001. A client that never reads is dropped by the endpoint, but ktor's CIO engine keeps its socket until it
reads or goes away ([platforms.md](../docs/platforms.md#udp-and-tcp-sockets-per-target)).

The module brings no server engine: the application depends on the one it runs. CIO
(`io.ktor:ktor-server-cio`, `io.ktor.server.cio.CIO`) runs on the JVM and natively and is the one the
tests use; another engine with WebSocket support, such as Netty on the JVM, is passed the same way. The
build's `verifyNoServerEngine` check fails if an engine appears among the published dependencies.

```kotlin
// build.gradle.kts: implementation("io.ktor:ktor-server-cio:3.6.3") // the ktor that kcoap uses
val server = CoapServer(listOf(KtorWebSocketListener.start(CIO, port = 8080)), scope) {
    resource("hello") { get { CoapResponse.content("Hello") } }
}
```

It is a module of its own so that WebSocket clients, browsers above all, never depend on ktor-server.

Verified by `KtorWebSocketTransportTest` (JVM) and `NativeWebSocketLoopbackTest` (Linux, macOS and the
iOS simulator) in `kcoap-transport-ktor-websocket` (real loopback
sockets, standalone and mounted, and a `coaps+ws` listener refusing a plain session),
`BrowserAgainstJvmListenerTest` there (a browser's WebSocket against
the listener on the JVM, and a listener that does not list the page refusing it),
`OriginCheckTest` and `HandshakeOriginTest` here (which origins are accepted, on every target), `ReliableLoopbackTest` and the libcoap interop tests, where `coap-client`
reaches it over `coap+ws`.
