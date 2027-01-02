# Guide: CoAP clients and servers

How to serve and request CoAP resources with kcoap over UDP, TCP and WebSockets. Every code block here is
compiled and run (on free ports instead of 5683) by
`kcoap-coap/src/jvmTest/kotlin/dev/kcoap/coap/GuideExamplesTest.kt`.

Modules: `kcoap-coap` (the stack, which brings the message model of `kcoap-coap-message` along),
`kcoap-transport-ktor` (UDP and TCP sockets),
`kcoap-transport-ktor-websocket` and `kcoap-transport-ktor-websocket-server` (WebSockets), and for tests
`kcoap-testkit` (a simulated network and in-memory connections).

## A server

```kotlin
suspend fun startServer(scope: CoroutineScope): CoapServer {
    val clock = object : ObservableResource("time") {
        override val attributes = ResourceAttributes(resourceTypes = listOf("ticks"), title = "Clock")
        override suspend fun handleGet(context: RequestContext) =
            CoapResponse.content(Clock.System.now().toString()).withOptions { maxAge(1) }
    }
    var stored = "nothing yet"
    val server = CoapServer(KtorUdpTransport.bind("127.0.0.1", 5683), scope) {
        resource("hello") {
            attributes = ResourceAttributes(title = "Greeting")
            get { CoapResponse.content("Hello, $peer") }
        }
        resource("store") {
            get { CoapResponse.content(stored) }
            put {
                stored = payloadAsText()
                CoapResponse.changed()
            }
        }
        resource("slow") {
            get {
                delay(2.seconds) // an Empty ACK goes out after 1 s; the response follows separately
                CoapResponse.content("finally")
            }
        }
        add(clock)
    }
    scope.launch {
        while (isActive) {
            delay(1.seconds)
            clock.notifyObservers()
        }
    }
    return server
}
```

- Resources are a tree by Uri-Path. Define them with the DSL, or subclass `CoapResource` and override
  `handleGet`, `handlePost`, `handlePut`, `handleDelete`, `handleFetch`, `handlePatch` or `handleIPatch`;
  other methods answer 4.05.
- A handler gets a `RequestContext`: the `method`, `path`, `query`, `options` and `payload` of the
  (verified, reassembled) request, the `peer` endpoint, its DTLS `peerIdentity`, the OSCORE
  `securityIdentity`, and `acknowledge()` to promise a separate response early. Like the client's
  `CoapRequest` it leaves out the messaging-layer fields (type, Message ID, token), which differ by transport.
- `CoapServerConfig.maxRequestBodySize` (1 MiB) bounds the request bodies the server assembles; larger ones
  get 4.13 with Size1 (RFC 7959 §2.9.3). A resource can take them [in pieces](#large-files) instead.
- Large responses and request bodies go block-wise automatically, in blocks that fit the transport's
  datagram size. `/.well-known/core` lists every resource with handlers that the caller may use (see
  [Message security](#message-security)), with `obs` for observable ones.
- A GET or FETCH that names the ETag its response would have gets a short 2.03 Valid instead of the body (RFC 7252
  §5.10.6.2), and so do notifications to a registration that named it (RFC 7641 §4.3.2). That is the server's work: a
  handler answers as always, but an ETag it sets must change whenever the representation does.
- An `ObservableResource` (or `observable()` in the DSL) is observed through GET or FETCH with Observe;
  call `notifyObservers()` whenever its state changes. Every notification must have the Content-Format of the first
  response, or none if that had none (RFC 7641 §4.2): a handler that changes it ends the observation with a 4.06.

A handler answers with an error by returning it, or, from code several calls below it, by throwing
`CoapResponseException` with it:

```kotlin
class Inventory(private val items: Map<Int, String>) {
    fun find(id: Int): String =
        items[id] ?: throw CoapResponseException(CoapResponse.error(CoapCode.NOT_FOUND, "no item $id"))
}

fun ResourceBuilder.items(inventory: Inventory) = resource("items") {
    get {
        val id = query.singleOrNull()?.toIntOrNull()
            ?: throw CoapResponseException(CoapResponse.error(CoapCode.BAD_REQUEST, "which item?"))
        CoapResponse.content(inventory.find(id))
    }
}
```

- The client gets the response as thrown, its diagnostic payload included, and the server logs it at DEBUG only,
  since an error response is an ordinary outcome. Thrown while a notification is produced, it ends the observation
  like any error notification (RFC 7641 §3.2).
- Any other exception of a handler is answered with a bare 5.00 Internal Server Error, without the exception's
  message, and logged at ERROR with its stack trace. A `withTimeout` of the handler's own that expires is one too:
  catch the `TimeoutCancellationException`, or use `withTimeoutOrNull`, to answer something else, such as 5.03
  with Max-Age. To turn your own exceptions into responses in one place,
  override `handle(context)` in a base class of your resources and catch them there.

## A client

```kotlin
suspend fun useServer(scope: CoroutineScope) {
    val client = CoapClient(KtorUdpTransport.bind("127.0.0.1"), scope)
    val server = "coap://127.0.0.1:5683"

    println(client.get("$server/hello").payloadAsText())
    client.put("$server/store", "on".encodeToByteArray(), ContentFormat.TEXT_PLAIN)
    println(client.get("$server/store") { accept(ContentFormat.TEXT_PLAIN) }.payloadAsText())
    println(client.get("$server/slow").payloadAsText())

    val links = client.discover(server, "rt=ticks")
    println(links.map { it.target })

    client.observe("$server/time").take(3).collect { println("time: ${it.payloadAsText()}") }
    client.close()
}
```

- Every call suspends until the whole response arrived: separate responses are awaited, Block1 and
  Block2 are done for you, a request answered by a 4.01 with Echo is repeated with that Echo, at most twice (under
  message security, only a verified one).
- `fetch`, `patch` and `ipatch` take a body and its Content-Format, since only that says what is asked
  (RFC 8132 §2.3.1, §3): `client.fetch(uri, "[1,2]".encodeToByteArray(), ContentFormat.JSON)`. A server refuses such a
  body without one with 4.15, and `CoapRequest` does not let you build it.
- `send(request)` is for a request whose answer nobody needs, such as a measurement that the next one replaces. It has
  the server keep quiet (No-Response, RFC 7967) and returns when a Confirmable request was acknowledged, or when a
  Non-confirmable one went out. Non-confirmable ones to one server go out at 1 byte per second on average (PROBING_RATE,
  RFC 7252 §4.7), unless its `TransmissionParameters` say that it can take more.
- Error codes come back as responses (`response.isSuccess`); everything else that goes wrong throws
  `CoapException` with a `reason` ([Errors](#errors)). Cancelling the coroutine cancels the exchange.
- `observe` returns a cold `Flow`: it registers when collected and deregisters (GET with Observe 1)
  when the collector stops. Collectors of the same resource share one registration, for a FETCH those with the same
  body, until message security uses a new context: a collector then gets a registration of its own. A large
  representation that cannot be downloaded, since a request got no answer or an error or the resource kept changing,
  does not end the flow: it goes on with the newest notification or asks again, reports
  `EndpointEvent.PartialBodyDropped`, and fails after the fifth such failure in a row.
- An observation ends with its server. Over a connection the client notices: the flow fails with `CONNECTION_CLOSED`.
  Over UDP nothing tells it, so it registers again once the last state is older than its Max-Age. The flow goes on, or
  fails with `TRANSMISSION_TIMEOUT` if the server does not answer. [Below](#observing-for-good) is a flow that goes on
  after that, too.
- A request with a Block2 option of its own that names a later block, `options { block2(BlockOption(4, false, 6)) }`,
  gets that block alone, with its Block2 and Size2 options. Every other response holds the whole body.
- `CoapClientConfig { ... }` sets the request timeout, which bounds the sending of a request and then the wait for its
  response, each on its own, a `preferredBlockSize`, which turns on early negotiation (RFC 7959 §2.4), a size limit
  for downloads (`maxResponseBodySize`) and the `EndpointResolver`:
  `EndpointResolver.Default` takes IP literals for every scheme and `localhost`, and leaves host names of
  `coap+tcp` and `coap+ws` to the connector. For the host names of `coap://` URIs, set
  `resolver = DnsEndpointResolver()` (kcoap-transport-ktor), which asks the platform, and so DNS, off the caller's
  thread and for 5 seconds at most; it takes an IPv4 address first, since a `KtorUdpTransport` bound with the
  defaults reaches only those on the native targets. A host that cannot be resolved fails the call with
  `UNRESOLVED_HOST`: `EndpointResolver.Default` throws it for a name, and whatever a resolver of your own throws
  becomes the cause of one. That includes a lookup that times out in its own `withTimeout`, so a
  `CancellationException` from a call always means that the calling coroutine was cancelled.
- `discover` reads the server's `/.well-known/core`; a malformed document is `BAD_RESPONSE`, saying where it
  broke. The link targets it returns are the server's text and mostly relative, so turn one into a URI with
  `resolveOrNull` on the server's `CoapUri`, which returns null instead of throwing:
  `server.resolveOrNull(link.target)`.
- `CoapUri.parse` resolves `.` and `..` before anything is sent (`/a/../b` is `/b`), takes percent-encodings of
  UTF-8 only, and throws `IllegalArgumentException` for a URI no request can carry: one with a fragment or user
  information, a `..` hidden as `%2E%2E`, or a host, path segment or query parameter longer than 255 bytes. To build
  a URI from names, such as user input with spaces or slashes in them, pass them unencoded as `pathSegments` to the
  constructor. `resolve` follows a relative reference of your own, as RFC 3986 §5.2 describes.
- A `coaps://` URI fails with `TRANSPORT_UNAVAILABLE` before its host is resolved: kcoap has no DTLS yet, and
  nothing goes out in plaintext (RFC 7252 §6.2). Protect `coap://` requests with OSCORE instead.
- A `coaps+tcp://` or `coaps+ws://` URI needs TLS (RFC 8323 §9): it fails the same way unless a connector or
  listener of the endpoint runs TLS for its scheme, and when the resolver maps it to a peer not reached over TLS.

### Observing for good

`observe` fails when the server cannot be reached. `observeWithRetry` begins again then, until the collector stops:

```kotlin
val request = CoapRequest(CoapCode.GET, CoapUri.parse("coap://192.0.2.1/state"))
client.observeWithRetry(request) { showOffline() }
    .collect { response -> if (response.isSuccess) show(response.payloadAsText()) }
```

It pauses for 2 seconds at first, then longer each time up to a minute, and adds a random part, so that the clients of a
server that restarts do not come all at once. `pause` sets other times. An error code of the server, such as a 4.04, is
an element of the flow too: look at `isSuccess`. The flow goes on after one that may pass, such as a 5.03, and completes
after the others.

How soon the client notices that the server restarted, or that nothing arrives any more:

- **Over UDP** it takes the Max-Age of the last state and 5 to 15 seconds more, a minute at least. Then the client
  registers again (RFC 7641 §3.3.1). An answer that says nothing new is not emitted. Each registration costs a request
  and an answer, and the download of a representation that needs several blocks; after a slow download the client waits
  ten times as long as that took. So give a resource that changes rarely a long Max-Age, if clients may show its old
  state for that long after a restart; without the option it is 60 seconds.
  `CoapClientConfig { renewObservations = false }` turns this off, and then a client waits for ever.
- **Over TCP, TLS and WebSocket** it notices when the connection ends, or when a Ping gets no answer
  (`ReliableTransportConfig.keepAliveInterval`, off by default).
- **At once** when the application calls `client.endpoint.networkChanged()`, as it should when a phone joined another
  network or the application is back in the foreground ([mobile lifecycle](platforms.md#mobile-lifecycle)).

An observation whose notifications come with Q-Block does not register again over UDP.

With EDHOC, pass `renewKeys`. A server that restarted has lost the keys, refuses every registration, and only a new
handshake helps. It runs when two registrations in a row were refused, and after the first one when there were no keys
to send it with. Without `renewKeys` the second such failure in a row ends the flow:

```kotlin
suspend fun runEdhoc(client: CoapClient, server: CoapUri, config: EdhocInitiatorConfig, peers: PeerSecurity) {
    val session = EdhocClientHandshake.over(client, server, config, crypto).run()
    peers.install(client, server, OscoreClient(session.oscore))
}

/** As [runEdhoc], and again as long as the server is busy, or away behind a proxy. */
suspend fun renewKeys(client: CoapClient, server: CoapUri, config: EdhocInitiatorConfig, peers: PeerSecurity) {
    while (true) {
        try {
            return runEdhoc(client, server, config, peers)
        } catch (failure: EdhocException) {
            if (!failure.isTransient) throw failure
        }
        delay(5.seconds)
    }
}

client.observeWithRetry(request, renewKeys = { renewKeys(client, server, config, peers) })
```

A handshake that gets no answer is tried again. So is one that the server has no place for now, that a restart of the
server cut in two, or that a [proxy](#a-proxy-for-other-servers) could not deliver: `isTransient` tells those from a
refusal. One that fails, since the server does not trust the client any more or cannot be trusted itself, ends the flow
with its `EdhocException`. That is why this is `run()` and not `runCombined()`, where the client would learn of a refusal
with its next request only and try again without end.

### Errors

Every call of `CoapClient`, `CoapEndpoint` and `CoapServer` fails at runtime with `CoapException` only, its
`cause` the lower layer's exception. `IllegalArgumentException` and `IllegalStateException` mean a mistake in
the calling code: a URI string that is not a CoAP URI, a FETCH without Content-Format, `observe` with a method other
than GET or FETCH.

| `reason` | What happened | What to do |
|---|---|---|
| `TRANSMISSION_TIMEOUT`, `RESPONSE_TIMEOUT`, `RESET` | The peer did not acknowledge, did not answer in time, or refused | Retry later; check the address |
| `RESPONSE_TIMEOUT` with a `MessageSecurityException` as `cause` | Responses came, but none verified, and RFC 8613 §8.4 drops those; the message says how many | Re-establish the context (run EDHOC), as for `UNVERIFIED_RESPONSE` |
| `RESPONSE_TIMEOUT` with another `cause` | The security layer itself failed on the response, which is logged at ERROR | A fault on this side: fix what the cause names, such as a key store |
| `SESSION_ENDED`, `CONNECTION_CLOSED` | The peer is gone: its DTLS session, its link or its connection ended, or the connection could not be opened: nobody listens on the port, or TLS does not accept the server's certificate or name | The next request opens a new one. When none could be opened, look at the message and `cause` first |
| `BAD_RESPONSE`, `BLOCKWISE_FAILED` | The response broke the protocol, or a body could not be assembled | Report it; retrying rarely helps |
| `MESSAGE_TOO_LARGE`, `IDENTIFIERS_EXHAUSTED` | A size limit, or a bound on exchanges or Message IDs (see [Limits](#limits-under-load)), was reached | Smaller bodies, fewer requests in flight |
| `SECURITY` | Message security could not protect the request; nothing was sent | Fix the context or install a protection (run EDHOC) |
| `UNVERIFIED_RESPONSE` | Only an error message security could not verify came back; or, with `ClientRederivation`, a POST or PATCH reached a server that had lost the keys | Re-establish the context: run EDHOC, or with `ClientRederivation` send the next request, and one more if that fails too; if they keep failing, call `renew()`, and with libcoap's server also open a new `CoapClient`. The request may have run. On the first request after `runCombined()` it is usually EDHOC that failed: see `exception.response` ([getting-started](getting-started.md#edhoc-then-oscore)) |
| `UNRESOLVED_HOST` | The resolver or a connector could not resolve the host | Retry once the network is back; correct the address when the message says that it is neither a host name nor an IP address; set `resolver` when it says that the default one takes no names |
| `TRANSPORT_UNAVAILABLE` | The endpoint has no transport for the URI's scheme; the scheme is `coaps`, which needs DTLS; or it is `coaps+tcp` or `coaps+ws` without a transport that runs TLS for it, or resolved to a peer not reached over TLS | Give the endpoint that transport; use OSCORE over `coap` until DTLS lands |
| `TRANSPORT_FAILED`, `CLOSED` | The endpoint's transport failed, or the endpoint was closed | Create a new endpoint |

A call after `close()` fails with `CLOSED` at once, before its host is looked up, and so does one that
races `close()`, a ping on any transport included. `Reason` may gain constants in any minor release, DTLS
for one, so a `when` over it keeps an `else` branch for the reasons it does not know.

`CoapException` extends `KcoapException`, like the exceptions of OSCORE, EDHOC and CBOR, so code that runs EDHOC
and then requests can catch `KcoapException` once. From Swift, the requests, `ping` and `discover` throw an
`NSError` whose `userInfo["KotlinException"]` is the `CoapException`. `CoapUri.parse`, and the calls that take a URI
as a string, throw one for a malformed URI too, with an `IllegalArgumentException` in it. Any other mistake of the caller
ends the process, as a failed precondition does in Swift.

### Caching responses

`CoapClientConfig.responseCache` lets a client keep 2.05 responses to GET and FETCH in memory and answer equal requests
from them (RFC 7252 §5.6). It is off by default, since such a response may be as old as its Max-Age:

```kotlin
val caching = CoapClientConfig { responseCache = ResponseCacheConfig(maxEntries = 100) } // off by default

suspend fun readForecast(client: CoapClient, uri: String) {
    println(client.get(uri).payloadAsText()) // asks the server
    println(client.get(uri).payloadAsText()) // still fresh: from the cache, without a message
    println(client.get(uri) { bypassesCache = true }.payloadAsText()) // asks the server all the same
    client.clearCache() // forgets everything
}

fun ResourceBuilder.forecast(read: () -> String) = resource("forecast") {
    get {
        val text = read()
        CoapResponse.content(text).withOptions { maxAge(600).etag(etagOf(text.encodeToByteArray())) }
    }
}
```

- **The server decides how long** a response stays fresh with Max-Age: 60 seconds when it sets none, not at all with 0.
  A response from the cache has the seconds that are left. One that is no longer fresh but has an ETag is validated: the
  server answers 2.03 Valid without the body, and the caller gets the whole 2.05. `etagOf` makes an ETag from the body
  for a handler that has no version to use. Its ETags are those of one running server: replicas behind one address, and a
  server whose clients should keep what they have over a restart, use a version.
- **What the client knows of, it takes into account.** A PUT, POST, DELETE, PATCH or iPATCH of its own makes it validate or
  forget what it keeps of that path, and of the Location in the answer, before the request goes out and when it is over;
  a notification does so before `observe` emits it, so a GET made on one never gets an older state. A change made by
  others shows once Max-Age is over, a new resource in the answer to `discover` as well.
- **Whose responses.** The cache belongs to one `CoapClient`. Under message security every security context has its own
  responses, and a new EDHOC session starts with none ([ADR 0020](adr/0020-response-cache.md)). What came protected lies
  in memory in plaintext until it is evicted, so call `clearCache()` when a user signs out.
- **Bounds.** `maxEntries` (256) and `maxBytes` (4 MiB, with options and bookkeeping counted) bound it; the response used
  longest ago goes first, and a larger one is not kept.
- **Not cached:** errors; requests with a condition (If-Match, If-None-Match), or with a block, an observation, a
  Proxy-Scheme or a Proxy-Uri of their own. Those of a client with `proxy` are cached, for each server apart. A body
  that came with Q-Block2 has the ETag of its transfer (see [Q-Block](#q-block-rfc-9177)), so validating it brings the
  whole body again.

### Large files

A body is a `ByteArray`, which both sides hold in memory. Where that is too much, for example for a firmware image that
goes to a hundred devices at once, either side can send and take it in pieces. On the wire nothing differs, so the other
side needs to know nothing of it:

```kotlin
/** A file as a body. Keep it open: a device may ask for a block again long after it got the last one. */
fun fileBody(file: FileChannel) = BodySource(file.size()) { offset, length ->
    withContext(Dispatchers.IO) {
        val bytes = ByteBuffer.allocate(length)
        while (bytes.hasRemaining() && file.read(bytes, offset + bytes.position()) > 0) Unit
        bytes.array()
    }
}

/** One image for any number of devices, and logs of up to 100 MiB from each. */
fun ResourceBuilder.maintenance(image: BodySource, version: ByteArray, logs: Path) {
    resource("firmware") {
        get { CoapResponse.content(image, etag = version, contentFormat = ContentFormat.OCTET_STREAM) }
    }
    resource("log") {
        putStreamed(maxSize = 100L shl 20) { pieces ->
            val upload = Files.createTempFile(logs, "log", ".part")
            try {
                upload.outputStream().use { file -> pieces.collect { file.write(it) } }
                Files.move(upload, logs.resolve("latest.log"), StandardCopyOption.REPLACE_EXISTING)
            } finally {
                Files.deleteIfExists(upload) // the client went away
            }
            CoapResponse.changed()
        }
    }
}

suspend fun maintain(client: CoapClient, server: String, log: BodySource, target: OutputStream) {
    val answer = client.put("$server/log", log, ContentFormat.OCTET_STREAM)
    check(answer.isSuccess) { "No log taken: ${answer.code}" }
    client.download("$server/firmware") { response ->
        check(response.isSuccess) { "No firmware: ${response.toResponse().payloadAsText()}" }
        println("${response.size} bytes to come")
        response.body.collect { target.write(it) }
    }
}
```

- **A `BodySource` is read at any place**, as the blocks go out, and may be up to 1 GiB. One source serves any number of
  peers, and nothing is kept of it but the blocks on their way. Its bytes must not change: another version is another
  source with another ETag. The ETag is yours to give, since the server does not read the whole body to make one.
- **Whoever takes the pieces sets the pace.** The next block is asked for when `collect` is done with the last piece.
- **Nothing may take effect before the last piece.** When the client goes away in the middle, `collect` fails, and what
  the handler returns is for nobody. Write to a temporary file, as above. An error that the handler returns early goes
  out at once and ends the upload.
- **Limits.** `maxSize` bounds an upload in pieces, and a larger one gets 4.13. `maxRequestBodySize` and
  `maxResponseBodySize` are for bodies in memory. A download in pieces has no limit but yours: `response.size` is what
  the server announced, and nothing makes it keep to that.
- **A download that stops can go on** with Block1 and Block2: collect `response.body` again inside the block of
  `download`, for example with `retryWhen`, and it goes on with the block that is missing. If the resource has changed
  meanwhile, it fails with `BLOCKWISE_FAILED`.
- **With Q-Block** it works the same, also under OSCORE, within a window: `maxRequestBodySize` and `maxResponseBodySize`
  say how much may wait for the application, and what comes beyond is dropped and asked for again. A handler that takes
  nothing for NON_PARTIAL_TIMEOUT (247 seconds) loses the upload. Each Q-Block2 body has an ETag of its own, so a
  download cannot go on once the server has dropped it (`QBlockServerConfig.maxCachedBodies`). What is
  taken in pieces over TCP and WebSockets comes with Block1 and Block2, whose answers hold the sender back.
- **The response cache** has no part in `download`.

## Client and server on one port

```kotlin
suspend fun peer(scope: CoroutineScope): Pair<CoapClient, CoapServer> {
    val endpoint = CoapEndpoint(KtorUdpTransport.bind("127.0.0.1", 5684), scope)
    val server = CoapServer(endpoint) { resource("status") { get { CoapResponse.content("ok") } } }
    return CoapClient(endpoint) to server
}
```

## Tuning the endpoint

```kotlin
val config = CoapEndpointConfig {
    parameters = TransmissionParameters(ackTimeout = 3.seconds, maxRetransmit = 6)
    separateResponseDelay = 500.milliseconds
    interceptors = listOf(object : MessageInterceptor {
        override fun onSend(to: Endpoint, message: CoapMessage) = message.also { println("-> $to $it") }
        override fun onReceive(from: Endpoint, message: CoapMessage) = message.also { println("<- $from $it") }
    })
    eventListener = EndpointEventListener { event -> if (event is EndpointEvent.Retransmitted) println(event) }
}
```

`CoapEndpointConfig` and `CoapClientConfig` are built this way: the block sets options on a `Builder`, and
every option it leaves out keeps its default. `CoapEndpointConfig.Default` and `CoapClientConfig.Default` have
every default, `toBuilder()` starts a changed copy of a configuration, and `CoapEndpointConfig.Builder()` builds
one step by step, which is also how Swift sets the options it needs, since Swift does not see Kotlin's default
arguments. Two Kotlin rules apply inside the block: a listener or resolver names its interface
(`EndpointEventListener { ... }`, `EndpointResolver { ... }`), because a lambda becomes a `fun interface` only
as a function argument; and an option's name means the option on both sides of the `=`, so give your value another
name, or say whose it is:

```kotlin
class DeviceApi(private val security: ClientMessageSecurity) {
    val config = CoapClientConfig { security = this@DeviceApi.security }
}
```

`requestTimeout = requestTimeout` with a property of your class compiles and sets nothing. Where that would weaken
security it does not compile: `security` and `proxy` of the client's configuration, `access` and `freshness` of a
resource and `payloadDumps` of the logging configuration can be set but not read. (A local variable or a parameter is
nearer than the option, so with one of those `this.security = security` sets the option.) Values are checked when the
configuration is built, which throws `IllegalArgumentException` for one out of range.

`TransmissionParameters` holds RFC 7252 §4.8's ACK_TIMEOUT, ACK_RANDOM_FACTOR, MAX_RETRANSMIT, NSTART,
PROBING_RATE and MAX_LATENCY and derives EXCHANGE_LIFETIME and the other §4.8.2 values. Interceptors see
every message at the wire, after OSCORE protection; `toString()` of a message never shows its payload.
The event listener gets retransmissions, timeouts, Resets, duplicates, rejected and malformed messages,
responses the client rejected, the requests a server finished, bounds reached and observer changes
([Monitoring](#monitoring)); `EndpointEvent.ObserverRemoved` says why an observer went with a
`Reason` (`DEREGISTERED`, `RESET`, `NOT_ACKNOWLEDGED`, `RESOURCE_REMOVED`, `ERROR_RESPONSE`, `SESSION_ENDED`,
`FAILED`) to count by, and a `detail` to log. New events and reasons may come in any minor release, so keep an
`else` branch in a `when` over them.

## Monitoring

Events say what happened, to count; `stats()` says what is held now, to graph. Both are cheap enough to leave
on in production: the listener runs outside the endpoint's locks, and `stats()` reads counts each layer keeps
current, without a lock. [Running a server](operating.md#metrics) has an adapter for Micrometer, and says what to alert
on.

```kotlin
val monitoring = CoapEndpointConfig {
    eventListener = EndpointEventListener { event ->
        if (event is EndpointEvent.RequestCompleted) {
            println("${event.method} ${event.resourcePath} -> ${event.responseCode} in ${event.duration}")
        }
    } + EndpointEventListener { event ->
        when (event) {
            is EndpointEvent.SecurityRejected -> println("security: ${event.reason} ${event.responseCode}")
            is EndpointEvent.ResponseRejected -> println("rejected a response: ${event.reason}")
            is EndpointEvent.MessageRejected -> println("rejected a message: ${event.reason}")
            else -> Unit
        }
    }
}

fun report(server: CoapServer) {
    println(server.endpoint.stats())
    println(server.stats())
}
```

- `RequestCompleted` comes once per request a server finished, Block1 and Q-Block1 blocks included, with the inner
  method and response code (also under OSCORE, whose outer codes are all an interceptor sees), the resource's path
  in the tree (null for a 4.04, never the client's Uri-Path, so it is safe as a metric label), whether No-Response
  suppressed the answer, the OSCORE identity, and the duration. The endpoint answers some requests before a server
  sees them: duplicates, from its deduplication cache, and the 5.03 of an overload, which `LimitReached` with
  `CONCURRENT_REQUESTS` counts.
- `SecurityRejected` comes when message security stopped a request: `VERIFICATION_FAILED` (answered unprotected, RFC
  8613 §8.2; under OSCORE the `error`'s cause is the `OscoreException`) or `FRESHNESS_CHALLENGE` (RFC 8613 Appendix
  B.1.2, and the first request in a context that a `ServerRederivation` does not know). `REQUEST_NOT_FRESH` is the
  answer of a resource that asks for [fresh requests](#fresh-requests); the first request of every client gets it, so do
  not alarm on it.
- `ResponseRejected` comes on the client for a response it did not act on: `VERIFICATION_FAILED`, dropped as RFC
  8613 §8.4 asks, and `UNVERIFIED`, an error without OSCORE. It is the only sign of a bad notification, which
  does not end an observation.
- `MessageRejected` and `MalformedMessage` say why with an enum, and what the parser or the stack saw in `detail`,
  which is for a log, not a label.
- `CoapEndpoint.stats()`: open exchanges, running handlers, kept transmissions, deduplication entries, reserved
  Message IDs and connections; `CoapServer.stats()`: observers, Block1 and Block2 transfers, Q-Block1 and Q-Block2
  bodies. Each names the bound it is held to in [Limits under load](#limits-under-load).
- `+` combines listeners; one that throws keeps the event from none of the others.

## Limits under load

A UDP source address proves nothing (RFC 7252 §11.4), so a server must survive a flood of requests from
forged addresses without running out of memory and without amplifying it towards the addresses they name
(§11.3). Every structure such a flood fills is bounded in total and per peer, with defaults sized for a
server; a constrained device sets smaller ones:

```kotlin
val limits = CoapEndpointConfig {
    maxDeduplicationEntries = 5_000
    maxDeduplicationEntriesPerPeer = 500
    maxReservedMessageIds = 20_000
    maxExchanges = 1_024
    eventListener = EndpointEventListener { event ->
        if (event is EndpointEvent.LimitReached) println("refused for ${event.peer}: ${event.limit}")
    }
}
```

| Bound (`CoapEndpointConfig`) | Default | At the bound |
|---|---|---|
| `maxDeduplicationEntries`, `maxDeduplicationEntriesPerPeer` | 50 000, 10 000 | The oldest message RFC 7252 §4.5 lets the endpoint process again makes room: an answered GET, PUT, DELETE, FETCH or iPATCH (under OSCORE any request, but only 45 s after its answer, when its client no longer sends it again; the replay window refuses a later copy, RFC 8613 §7.4), a message answered with a Reset, a request refused or dropped before anything acted on it and before message security verified it. Otherwise the new message is dropped without an answer. POSTs take three quarters at most, so a POST flood never keeps out a GET, nor the responses to the endpoint's own requests |
| `maxReservedMessageIds`, `maxReservedMessageIdsPerPeer` | 262 144, 65 536 | A request or separate response that needs a new Message ID is refused, since §4.4 forbids reusing one within EXCHANGE_LIFETIME, and a notification goes later with the latest state, the observer kept. Responses to Non-confirmable requests, which a flood from forged addresses draws, are refused already at three quarters, so the rest stays free for what the endpoint must send. Piggybacked responses need none |
| `maxExchanges`, `maxExchangesPerPeer` | 16 384, 256 | In total, the oldest Non-confirmable message kept only for a Reset is forgotten, then the oldest Confirmable one still unacknowledged after a retransmission is given up, as a spoofed source never acknowledges; blocks of a Q-Block1 upload over TCP or WebSockets that hardly get its response make room, too; otherwise a request fails with `IDENTIFIERS_EXHAUSTED`, a separate response is not sent, and a notification goes later with the latest state |
| `maxConcurrentRequests` | 256 | A Confirmable request gets a piggybacked 5.03 with Max-Age 2, a Non-confirmable one is dropped |

The observer bounds are in `CoapServerConfig` (`maxObservers`, `maxObserversPerPeer`,
`maxObserversPerResource`: a registration beyond them is served without Observe, RFC 7641 §4.1; with message security,
clients that nothing verified have as many places again, apart), the connection bounds in `ReliableTransportConfig`.
What a bound refuses is reported as
`EndpointEvent.LimitReached`, whose `limit` names the bound, so a metrics adapter can count each.

A response much larger than its request, sent to a forged address, still amplifies an attack on that address
(RFC 9175 §2.6). `CoapServerConfig.amplification` chooses which responses wait until the client has shown, by
returning an Echo value, that it receives at its address: by default only Q-Block2 bursts. A server that faces
the Internet should set `AmplificationPolicy.ALL_RESPONSES`, which holds back every response larger than three
times its request; it is not the default because a client without RFC 9175 cannot answer the 4.01 with Echo.

**Too Many Requests** (RFC 8516). A server that wants a client which asks too often to wait answers with
4.29 and the wait as Max-Age; a client that gets one waits it out before it asks again:

```kotlin
fun ResourceBuilder.readings(limiter: Limiter) = resource("reading") {
    get {
        if (limiter.tooOften(peer)) CoapResponse.tooManyRequests(30.seconds, "one reading every 30 s")
        else CoapResponse.content("21.5")
    }
}

suspend fun readPolitely(client: CoapClient, uri: String): CoapResponse =
    RetryAfter(maxWait = 1.minutes).request(client, CoapRequest(CoapCode.GET, CoapUri.parse(uri)))
```

`tooManyRequests` rounds the wait up to whole seconds. `RetryAfter` sends the request again after each 4.29
or 5.03 once its `retryAfter` (the Max-Age, 60 seconds without one) has passed, `maxAttempts` times in all
(3), and returns a refusal whose wait is longer than `maxWait` at once rather than ask too early. Cancelling
the caller ends the wait. Without message security a 4.29 can be forged (RFC 8516 §5): `maxWait` bounds what
that costs. RFC 8516 §3 keeps 4.29 for the clients that ask too often, and 5.03 for an overload of all, which
is what `maxConcurrentRequests` answers. kcoap has no rate limiter of its own: per-client state can add to
the load it is meant to shed, so the policy (`Limiter` above) is the application's.

## Over TCP and WebSockets

CoAP over reliable transports (RFC 8323) uses the same client and server: the URI scheme picks the
transport. A server takes listeners, a client takes connectors; both can also share a `CoapEndpoint`
with a UDP transport: `CoapEndpoint(scope, config, transport = udp, connectors = ..., listeners = ...)`.
Block-wise, Observe, Q-Block, Echo, access policies and OSCORE run the same code on every transport.

```kotlin
suspend fun reliableServer(scope: CoroutineScope, tcpPort: Int, webSocketPort: Int): CoapServer {
    val listeners = listOf(
        KtorTcpListener.bind("127.0.0.1", tcpPort), // coap+tcp
        KtorWebSocketListener.start(CIO, "127.0.0.1", webSocketPort), // coap+ws, at /.well-known/coap
    )
    return CoapServer(listeners, scope) {
        resource("hello") { get { CoapResponse.content("Hello over ${peer::class.simpleName}") } }
    }
}

suspend fun reliableClient(scope: CoroutineScope, tcpPort: Int, webSocketPort: Int) {
    val client = CoapClient(listOf(KtorTcpConnector(), KtorWebSocketConnector()), scope)
    println(client.get("coap+tcp://127.0.0.1:$tcpPort/hello").payloadAsText())
    println(client.get("coap+ws://127.0.0.1:$webSocketPort/hello").payloadAsText())
    println(client.ping("coap+tcp://127.0.0.1:$tcpPort"))
    client.close()
}
```

- Modules: `kcoap-transport-ktor` (TCP on ktor-network), `kcoap-transport-ktor-websocket` (the WebSocket
  client on the ktor client, any engine, browsers included) and `kcoap-transport-ktor-websocket-server`
  (a standalone server on the ktor engine you pass, such as `io.ktor.server.cio.CIO` from
  `io.ktor:ktor-server-cio`, or `routing { coapOverWebSockets(listener) }` inside your own ktor
  application). The server module brings no engine of its own.
- Binding to 127.0.0.1 keeps other machines out, but not web pages: any page in a browser on this machine can open a
  WebSocket to it. The WebSocket listener therefore refuses pages from elsewhere ([below](#web-pages)). The TCP listener
  needs no such check: it closes the connection on whatever a browser can send it.
- The client opens a connection when a request needs one, sends its CSM, waits for the server's
  (RFC 8323 §3.3) and reuses the connection for every request to that peer. An idle connection it opened
  is released (§5.5). If a connection closes, its exchanges fail with
  `CoapException.Reason.CONNECTION_CLOSED` and its observations end; reconnecting is the next request.
- Messages are as large as the peer's Max-Message-Size allows, so bodies that fit need no blocks. Larger
  ones go block-wise, in BERT blocks (§6) when both CSMs announce BERT.
- Observe works as over UDP. Notifications carry no message type, their Observe values are ignored in
  favour of arrival order (§7.1), and cancelling always deregisters (§7.4).
- A server needs no settings against clients that stall or vanish: one that is silent for ten minutes gets a Ping and is
  dropped if nothing answers, one that takes no data for a minute is dropped, and one connection runs at most half of the
  handlers. The bounds are in [architecture.md](architecture.md#the-coap-endpoint-as-built).
- `ping` sends a CoAP Ping and waits for the Pong (§5.4); `endpoint.ping(peer, custody = true)` asks for
  Custody (§5.4.1).
- A request or ping to a scheme the endpoint has no transport for, such as `coap://` on a client made from
  connectors only, fails at once with `CoapException.Reason.TRANSPORT_UNAVAILABLE`, naming the scheme.
- `coaps+tcp` goes over `KtorTlsConnector` (kcoap-transport-ktor, on the JVM), which checks the server's
  certificate against the platform trust store or given anchors and takes a pinning hook, and is served by
  `KtorTlsListener` ([below](#coapstcp-on-the-jvm)); `coaps+ws` over `wss://`
  on the engine's TLS, where it authenticates the server: `KtorWebSocketConnector()` serves it on Apple and the
  web, not on the JVM and Android, whose CIO engine does not check host names fully, so there pass an `HttpClient`
  of your own. Which runtime has which TLS, and how servers terminate it, is in
  [platforms.md](platforms.md#tls-support-per-runtime).

```kotlin
val reliableConfig = CoapEndpointConfig {
    reliable = ReliableTransportConfig(
        maxMessageSize = 64 * 1024 + 512, // announced in the CSM; BERT blocks of up to 64 KiB, 63 KiB under OSCORE
        idleTimeout = 2.minutes, // release connections this side opened after 2 idle minutes
        keepAliveInterval = 30.seconds, // Ping a quiet connection; abort it if nothing answers
        acceptedIdleTimeout = 5.minutes, // a server Pings a client this quiet; null leaves it alone
        writeStallTimeout = 30.seconds, // drop a peer that takes nothing for this long
    )
}
```

Under message security a message stays below 64 KiB, however much the peer takes: OSCORE's default algorithm,
AES-CCM-16-64-128, protects at most 65535 bytes at once (RFC 3610 §2). Larger bodies go in more blocks; nothing
needs to be configured, as long as `securityReserve` is not set to 0.

`EndpointEvent`s report connections opened and closed, CSMs, Releases and Aborts. On virtual time,
`kcoap-testkit`'s `InMemoryConnections` stands in for sockets:

```kotlin
@Test
fun overConnections() = runTest {
    val connections = InMemoryConnections()
    val config = CoapEndpointConfig { timeSource = testScheduler.timeSource }
    CoapServer(listOf(connections.listen(5683)), backgroundScope, endpointConfig = config) {
        resource("hello") { get { CoapResponse.content("Hello") } }
    }
    val client = CoapClient(listOf(connections.connector), backgroundScope, endpointConfig = config)
    assertEquals("Hello", client.get("coap+tcp://127.0.0.1:5683/hello").payloadAsText())
}
```

### Web pages

A browser lets any page open a WebSocket to any server that it reaches, one on 127.0.0.1 or in a home network included,
and only says in the `Origin` header where the page comes from (RFC 6455 §10.2). `KtorWebSocketListener` accepts clients
that are no browsers and pages of the server's own origin, and answers others with 403. A page that is served from
somewhere else, during development too, has to be listed:

```kotlin
suspend fun serverForAPage(scope: CoroutineScope, port: Int): CoapServer {
    val pages = listOf("https://app.example", "http://localhost:3000") // scheme, host and port
    val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", port, allowedOrigins = pages)
    return CoapServer(listOf(listener), scope) { resource("hello") { get { CoapResponse.content("Hello") } } }
}
```

`KtorWebSocketListener(allowedOrigins = pages)` is the same for a listener in your own ktor application. The server's own
page needs no entry over `https`, or over `http` at an IP address or `localhost`. Over `http` under a name it does,
because of DNS rebinding. When a page is refused, the log has the origin to list. The rules are in the
[module's README](../kcoap-transport-ktor-websocket-server/README.md#web-pages), the reasons in
[ADR 0023](adr/0023-web-origins.md).

This is no access control: every other program connects without an `Origin`. A resource that is not for everybody needs
[message security](#message-security) and an access policy, on 127.0.0.1 too.

### `coaps+tcp` on the JVM

`KtorTlsListener` and `KtorTlsConnector` run CoAP over TLS on the JVM and Android, with the platform's own TLS. The
server needs a key store with its private key and certificate, and may ask clients for theirs:

```kotlin
suspend fun secureServer(scope: CoroutineScope, keyStore: KeyStore, password: CharArray, clientCa: X509Certificate, port: Int = 5684): CoapServer {
    val config = TlsServerConfig(
        identity = TlsIdentity(keyStore, password), // the certificate that names this host, its chain and its key
        clientCertificates = TlsClientCertificates.Optional(TlsTrust.Anchors(listOf(clientCa))),
    )
    return CoapServer(listOf(KtorTlsListener.bind(config, port = port)), scope) {
        resource("time") { get { CoapResponse.content("12:00") } } // for everybody
        resource("door") {
            access = AccessPolicy { subjectOf(it.peerIdentity) == "CN=gate" } // for one client
            put { CoapResponse.changed() }
        }
    }
}

fun subjectOf(identity: PeerIdentity): String? = (identity as? PeerIdentity.Certificate)?.let {
    val certificate = CertificateFactory.getInstance("X.509").generateCertificate(it.chain[0].inputStream())
    (certificate as X509Certificate).subjectX500Principal.name
}

fun secureClient(scope: CoroutineScope, serverCa: X509Certificate, keyStore: KeyStore, password: CharArray): CoapClient {
    val config = TlsClientConfig(
        trust = TlsTrust.Anchors(listOf(serverCa)), // without it, the platform's trust store
        identity = TlsIdentity(keyStore, password), // for servers that ask for a certificate
    )
    return CoapClient(listOf(KtorTlsConnector(config)), scope)
}
```

- **The server's certificate must name the host in the URI**, by a DNS name or IP address in its subjectAltName (RFC
  9525 §6). The Common Name does not count.
- **A client's certificate says who it is, not what it may do.** `AccessPolicy.Authenticated` admits every client whose
  certificate the authority vouches for; a policy like the one above picks. Trust the authority that issues your
  clients' certificates: with `TlsTrust.Platform`, anybody with a certificate from a public authority would be let in.
- **Ports other than 5684** need the ALPN protocol `coap` (RFC 8323 §8.2), which kcoap and libcoap negotiate by
  themselves. `allowsAnyPortWithoutAlpn` on either configuration is for a peer that does not. Android has ALPN from API
  level 29 on.
- **What went wrong** in a handshake is in the causes of the client's `CoapException`: the certificate and why it was
  refused, or the alert the server sent. On the server, the logger of the transport says it at DEBUG.

What TLS each runtime has is in [platforms.md](platforms.md#tls-support-per-runtime).

## Over a link of your own

CoAP needs no IP network. Whatever carries packets of some dozen bytes to a peer and back can be a `DatagramTransport`:
a BLE connection, a serial line with framing, a radio. Packets may get lost or come twice, as on UDP. A peer is an
`Endpoint.Opaque`, with the name of the link and an address that means something to the transport:

```kotlin
/** What the application has: packets to and from devices, and the news that one of them is out of reach. */
interface Radio {
    class News(val device: String, val packet: ByteArray?)

    suspend fun news(): News // fails when the radio is off
    suspend fun write(device: String, packet: ByteArray)
    fun packetSize(device: String): Int // as agreed with the device
    fun stop()
}

class RadioTransport(private val radio: Radio) : DatagramTransport {
    override val maxDatagramSize: Int = 128 // what every device takes

    override fun maxDatagramSize(to: Endpoint): Int =
        if (to is Endpoint.Opaque) radio.packetSize(to.address) else maxDatagramSize

    override suspend fun send(to: Endpoint, datagram: ByteArray) {
        require(to is Endpoint.Opaque) { "$to is not reached by radio" }
        radio.write(to.address, datagram)
    }

    override suspend fun receive(): DatagramEvent {
        val news = radio.news()
        val device = Endpoint.Opaque("radio", news.device)
        return news.packet?.let { DatagramEvent.Received(device, it) }
            ?: DatagramEvent.SessionEnded(device, SessionEndReason.TIMEOUT)
    }

    override suspend fun close() = radio.stop()
}

/** One server for the devices on the network and those on the radio. */
suspend fun hub(scope: CoroutineScope, port: Int, radio: Radio): CoapServer {
    val udp = KtorUdpTransport.bind("127.0.0.1", port)
    val transport = CombinedTransport(udp, links = mapOf("radio" to RadioTransport(radio)))
    return CoapServer(transport, scope) { resource("time") { get { CoapResponse.content("12:00") } } }
}

/** A client for `coap://lamp-7/…`, where the host is the name of a device. */
fun radioClient(scope: CoroutineScope, radio: Radio): CoapClient {
    val config = CoapClientConfig { resolver = EndpointResolver { uri -> Endpoint.Opaque("radio", uri.host) } }
    return CoapClient(RadioTransport(radio), scope, config)
}
```

- **`SessionEnded` says that a peer is gone.** What is in progress with it fails at once with `SESSION_ENDED`, instead of
  after a minute and a half of retransmissions, its observations end, and the other peers notice nothing. Report it
  before the first packet of the peer's next connection. Without it all of this ends by its timeouts, as over UDP.
- **Blocks follow the packet size of each peer**, `maxDatagramSize(to)`. CoAP's own header and options take 20 to 50
  bytes of a packet and OSCORE about 20 more, and a block has at least 16. Smaller packets need segmentation below.
- **OSCORE contexts stay** when a peer is gone, as they do not depend on a connection: a device that is back goes on
  with its keys. A handshake of EDHOC that waits for its last message can be dropped with
  `EdhocServer.forgetPendingSessions(peer)`.
- **A `CombinedTransport`** makes one endpoint of several links. It fails as a whole when one of them fails, so put a
  `ReopeningTransport` around a link that can be switched off.

## A proxy for other servers

A page in a browser has WebSockets and no UDP, and a device on a local network is out of reach from outside. A **forward
proxy** (RFC 7252 §5.7.2) stands between: the client names the server it wants, and the proxy asks that one over UDP. A
`CoapServer` is one when its configuration has a `ForwardProxy`, over whatever transports its clients come:

```kotlin
suspend fun gateway(scope: CoroutineScope, port: Int, device: String): CoapServer {
    val proxy = ForwardProxy(
        addresses = listOf(CoapUri.parse("coap+ws://127.0.0.1:$port")), // all that clients may use
        policy = ProxyTargets {
            network("10.20.0.0/16") // the devices in this network, on port 5683
            except("10.20.0.1") // but not the router
            server("coap://boiler.example.org", within = "10.30.0.0/16") // one by its name, only in that network
            server(device) // one by its address, such as "coap://192.0.2.7:5684"
        },
        upstream = CoapEndpoint(KtorUdpTransport.bind(), scope), // yours to close, after the server
        config = ForwardProxyConfig { resolver = DnsEndpointResolver() }, // only for targets with names
    )
    val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", port)
    return CoapServer(listOf(listener), scope, CoapServerConfig(proxy = proxy)) {
        resource("status") { get { CoapResponse.content("up") } } // resources of its own, as in any server
    }
}

suspend fun readThroughGateway(scope: CoroutineScope, port: Int, device: String): String {
    val config = CoapClientConfig { proxy = CoapUri.parse("coap+ws://127.0.0.1:$port") }
    val client = CoapClient(listOf(KtorWebSocketConnector()), scope, config)
    val temperature = client.get("$device/temperature").payloadAsText()
    client.close()
    return temperature
}
```

The client asks for the device's URI as if it reached it. Observing, transfers in blocks, the response cache, OSCORE and
EDHOC work as without a proxy, and `PeerSecurity` keeps a protection for each server. Over UDP a Non-confirmable `send`
may be answered with the question for the client's address, which `CoapClient` answers by sending it again. If that
question is lost, so is the update, and nobody hears of it: send what matters Confirmable. Even then `send` returns once
the proxy has the request, unless the device answers within a second. A device that is off, or has lost its keys in a
restart, goes unnoticed, so ask for a response from time to time.

**Everybody who reaches the proxy reaches what its policy permits**, with the proxy's address and from inside your
network. So:

- List the devices, not the whole network. A network that is listed includes the router and the proxy's own host, by its
  address there. `ProxyTargets` permits loopback and link-local addresses only to `server(...)` with the address itself.
- The devices need [message security](#message-security) of their own. To them every request comes from the proxy, so an
  access policy that looks at the address lets everybody in.
- To tell clients apart, write a `ProxyPolicy` that looks at `request.peerIdentity` or `request.peer`, and asks a
  `ProxyTargets` about the rest. A certificate over TLS gives an identity; OSCORE does not, as it ends at the device.
- Check the [origins of web pages](#web-pages) as for every WebSocket server.
- The proxy reads and could change whatever OSCORE does not protect, and what it says itself, such as a 5.04, is not
  protected either: an OSCORE request then ends with `CoapException.Reason.UNVERIFIED_RESPONSE`.

| The client gets | When |
|---|---|
| 5.05 Proxying Not Supported | the policy, or a rule of the proxy, does not permit the server, or its name leads nowhere. It never says which |
| 5.04 Gateway Timeout | the server did not answer within `requestTimeout` (2 minutes) or the whole answer took longer than `exchangeTimeout` (4 minutes). Or a POST or PATCH went out and then lost its place to another request: whether it ran is not known |
| 5.02 Bad Gateway | the server refused the request with a Reset, or its answer cannot be passed on, for example because it is larger than `maxResponseBodySize` (256 KiB) |
| 5.03, 4.29 with Max-Age | the proxy is [at a limit](operating.md#a-coap-proxy-for-devices), or this client is. Also as the last notification, when the observation made room for another client |
| 4.00 Bad Request | the request leaves out the host or port, and the proxy has several `addresses` that it may have been sent to |
| 4.01 with Echo | the client came over UDP and has to show that it receives at its address; `CoapClient` answers by itself |
| 4.02 Bad Option | the request has an option that the proxy does not know and must not pass on, such as Q-Block |
| 5.08 Hop Limit Reached | it went through too many proxies (RFC 8768); the text names them |

The proxy keeps no responses for other clients, forwards to `coap` servers over UDP only, and speaks no HTTP. It is no
reverse proxy either: for that, answer in a handler with what a `CoapClient` of yours gets. The reasons are in
[ADR 0026](adr/0026-forward-proxy.md), and what to look at when you run one in
[Running a server](operating.md#a-coap-proxy-for-devices).

## Q-Block (RFC 9177)

Q-Block moves large bodies in bursts of blocks instead of one round trip per block, and recovers lost
blocks without stopping the burst. It is **off by default on both sides**; with it off, nothing changes:
bodies use Block1 and Block2 (RFC 7959). Turn it on in the server and in the client:

```kotlin
suspend fun qBlockServer(scope: CoroutineScope, port: Int): CoapServer {
    val big = ByteArray(20_000) { (it % 251).toByte() }
    var stored = ByteArray(0)
    val config = CoapServerConfig(qBlock = QBlockServerConfig(isEnabled = true)) // off by default
    return CoapServer(KtorUdpTransport.bind("127.0.0.1", port), scope, config) {
        resource("big") { get { CoapResponse.content(big, ContentFormat.OCTET_STREAM) } }
        resource("upload") {
            put {
                stored = payload
                CoapResponse.changed()
            }
            get { CoapResponse.content(stored, ContentFormat.OCTET_STREAM) }
        }
    }
}

suspend fun qBlockClient(scope: CoroutineScope, port: Int) {
    val config = CoapClientConfig { qBlock = QBlockClientConfig(mode = QBlockMode.PROBE) } // OFF by default
    val client = CoapClient(KtorUdpTransport.bind("127.0.0.1"), scope, config)
    val server = "coap://127.0.0.1:$port"
    // Non-confirmable requests get Non-confirmable bursts; Confirmable ones go block by block.
    val body = client.get("$server/big") { nonConfirmable() }.payload
    client.put("$server/upload", body) { nonConfirmable() }
    println("${body.size} bytes down and up")
    client.close()
}
```

- **Finding out.** `QBlockMode.PROBE` asks each server once, with the Confirmable
  `GET /.well-known/core` carrying Q-Block2 that libcoap sends too, and the endpoint remembers the answer
  for `capabilityLifetime` (1 hour) for all its clients. A server that does not take Q-Block gets RFC 7959.
  `ASSUME_SUPPORTED` skips the probe for servers you know; a rejection still falls back to RFC 7959. A request with
  `avoidsQBlock = true` goes with RFC 7959 in either mode, for a resource that does not take Q-Block on a server that
  otherwise does. EDHOC's messages always go like that.
- **Message type.** A body follows its request: `nonConfirmable()` gives the bursts of MAX_PAYLOADS
  (10) blocks of §7.2, with 2.31, Continue and lists of missing blocks; the default Confirmable request
  sends one block per ACK. A Non-confirmable body holds one NSTART slot towards the peer while it lasts.
- **Observe.** Where both sides have Q-Block on, `observe` registers with Q-Block2 and every
  notification comes as a Q-Block2 body, emitted once it is whole.
- **Behind a proxy** (`CoapClientConfig.proxy`) the client keeps Q-Block off, whatever `mode` says: a proxy that does
  not know its options has to refuse them (RFC 9177 §4.1), and kcoap's [forward proxy](#a-proxy-for-other-servers)
  does, with 4.02. Bodies go with Block1 and Block2, one round trip to the device for each block: 1 MiB in blocks of
  1024 bytes takes 1,024 of them, almost two minutes at 100 ms each. For a large file to many devices, upload it once to
  a server of yours next to them, whose `CoapClient` sends it on with Q-Block.
- **TCP and WebSockets.** The client keeps Q-Block off there (`onReliableTransports = false`), since
  BERT does the same with fewer messages; the server takes it (`QBlockServerConfig.onReliableTransports`).
- **OSCORE.** Q-Block under message security is opt-in on both sides: `withMessageSecurity = true` in
  `QBlockClientConfig` and in `QBlockServerConfig`, with kcoap-oscore on both. Otherwise protected bodies
  use Inner Block1 and Block2. libcoap 4.3.5 protects only one response per request, so against it keep
  the defaults. After EDHOC's `runCombined()` a body as the first request waits one round trip for message_3
  ([kcoap-edhoc-oscore](../kcoap-edhoc-oscore/README.md#client)).
- **Amplification.** RFC 9177 §11 does not recommend Q-Block without security, and the server warns
  once at start. Under the default `AmplificationPolicy.Q_BLOCK_BURSTS` a client that nothing
  authenticated gets a 4.01 with Echo before its first burst (RFC 9175 §2.4); kcoap's client, and libcoap's,
  repeat the request with the Echo value.
- **Parameters.** `TransmissionParameters` holds MAX_PAYLOADS, NON_TIMEOUT, NON_RECEIVE_TIMEOUT and
  NON_MAX_RETRANSMIT (Table 3); MAX_PAYLOADS must be the same on both peers. Each body gets an ETag of its
  own, which replaces the resource's ETag on Q-Block2 bodies, so a client's cache cannot validate one.
- **Events.** `EndpointEvent.QBlockFallback` reports a server found not to take Q-Block,
  `QBlockRecovery` blocks asked for again, and `PartialBodyDropped` a body given up, which a client also reports for
  a large notification without Q-Block.

## Message security

`CoapServerConfig(security = …)` and `CoapClientConfig { security = … }` take the SPI from
`dev.kcoap.coap.security` that `kcoap-oscore` implements. The stack calls it between the exchange layer
and messaging, as RFC 8613 Figure 1 does: resources see decrypted requests, every block and every
notification is protected on its own, and failures are answered unprotected with Max-Age 0.

Configuring it fails closed ([ADR 0008](adr/0008-fail-closed-message-security.md)):

- **Who may use a resource** is its `AccessPolicy`: `access = AccessPolicy.Public` in the DSL (or override
  `CoapResource.access`), `MessageSecurityRequired`, `Authenticated` (message security, or DTLS/TLS for the
  hop), or a lambda on the `AccessRequest`, which carries the method, the path, the resource, the peer, the
  `securityIdentity` and the channel's `peerIdentity`. A policy covers the resource and everything below it
  that sets none; `CoapServerConfig.defaultAccess` covers the rest, and is `MessageSecurityRequired` when
  `security` is set, `Public` otherwise. `/.well-known/core` and the EDHOC resource are `Public`.
- **The policy decides first.** A refused request gets 4.01 (4.03 when message security authenticated it and
  the policy still says no) before any handler runs, any Block1 or Q-Block1 body is kept, any observation is
  registered or cancelled, or any burst goes out. A path that does not exist is refused like its nearest
  existing ancestor, so protected names do not leak through 4.04. `/.well-known/core` lists only what the
  caller may use, and marks OSCORE-only resources with `osc` (RFC 8613 §9).
- **The policy decides again before each notification**, so a client whose right ends gets no new value: its
  observation ends with a 4.01 or 4.03. See [Revoking a client](#revoking-a-client).
- **Who sent it.** `securityIdentity` is the identity of the security context: an `OscoreIdentity` (Recipient
  ID and ID Context), or, for a context EDHOC established, an `EdhocIdentity` with the peer's authenticated
  credential (kcoap-edhoc-oscore). An Observe registration belongs to the identity that made it, so one client
  can neither replace nor cancel another's, nor register on its endpoint and token: that is answered as a
  plain GET.
- **What the client acts on.** Only responses its security layer verified. OSCORE sends its errors without
  protection (RFC 8613 §8.2), and anyone who sees the token can send one too, so such a response neither
  has the request repeated with its Echo value nor steers a block-wise or Q-Block body nor ends an
  observation. A request answered only that way fails with `CoapException` and
  `Reason.UNVERIFIED_RESPONSE`; `exception.response` is the error as it came. A server that lost its
  context answers like this: run EDHOC again rather than repeating a request that may already have run.
- **No silent plaintext.** `OscoreClient` fails a request its resolver finds no context for, and
  kcoap-edhoc-oscore's `PeerSecurity` one to a server without an installed protection, before anything is
  sent: the client throws `CoapException` with `Reason.SECURITY`, whose `cause` is the security layer's
  `MessageSecurityException`; `allowUnprotected = true` on either sends such
  requests in plain CoAP on purpose. A call or an observation that began under protection never goes on without it: when
  the protection is removed meanwhile, it fails with `Reason.SECURITY` at its next block. Discovering the EDHOC resource before the handshake therefore takes a
  plain client (or `/.well-known/core` in `PeerSecurity`'s `unprotectedPaths`); a Q-Block probe the security
  layer will not send yet is skipped for that request, so EDHOC works on a client with `QBlockMode.PROBE`.
  After the handshake, `PeerSecurity.install(client, serverUri, protection)` installs the protection for the
  endpoint the client's own resolver finds for that URI, the one its requests go to.

### Revoking a client

What a client may do ends in one of two ways, and its observations end with it
([ADR 0019](adr/0019-revocation.md)):

- **Its right.** The `AccessPolicy` refuses it from now on. Its next request gets a 4.03, and so does each of its
  observations, instead of the next notification.
- **Its context.** `contexts.remove(context)` makes the client unknown: its requests get an unprotected 4.01 "Security
  context not found", and no notification is protected with that context again, nor the rest of a Q-Block body. Its
  observations end without a message, since the last one would have to be protected with the context that was withdrawn.
  The client notices at its next request. A client of EDHOC runs it again and is refused, or not, by the credential
  resolver. With a `ServerRederivation` it takes `clients.remove(recipientId)`, since a client that only loses its
  context gets another one.

To do both and tell a client with a pre-shared key, take the steps in this order:

```kotlin
val contexts = InMemoryContextRepository()
val revoked: MutableSet<SecurityIdentity> = ConcurrentHashMap.newKeySet()

val config = CoapServerConfig(
    security = OscoreServer(contexts),
    defaultAccess = AccessPolicy { it.securityIdentity != null && it.securityIdentity !in revoked },
)

suspend fun revoke(client: OscoreIdentity, context: SecurityContext, server: CoapServer) {
    revoked += client              // 1. what the policy asks
    server.recheckObservations()   // 2. each observation that may not go on ends with a protected 4.03
    delay(5.seconds)               // 3. leave time for those messages; the policy already refuses the client
    contexts.remove(context)       // 4. the context goes
}
```

Both halves of the policy count. A request without OSCORE has no identity, and that is in no set of revoked clients: the
second half alone would let everybody in who does not use OSCORE. The policy governs every resource that has none of its
own; one with an `access` of its own has to ask for `revoked`, too. The set does not outlive the process, so also take the
key out of the place that the server reads its keys from when it starts.

**With a `ServerRederivation`** the last step is `clients.remove(recipientId)`. The client has the same identity
whatever its keys are, `OscoreIdentity(recipientId, null)`, so that is what goes into `revoked`.

**A client of EDHOC** gets new keys, and with them a new `OscoreIdentity`, with every handshake. What stays is its
credential. So a list of the credentials that are trusted decides about both, the handshake and each request:

```kotlin
val trusted: MutableSet<AuthenticationCredential> = ConcurrentHashMap.newKeySet()

// for EdhocResponderConfig
val resolver = CredentialResolver { TrustedCredentials(crypto, trusted.toList()).resolve(it) }

// for CoapServerConfig.defaultAccess
val onlyTrusted = AccessPolicy { request ->
    val client = request.securityIdentity as? EdhocIdentity
    client != null && client.peerCredential in trusted
}

fun revoke(client: AuthenticationCredential, server: CoapServer) {
    trusted -= client              // no request and no handshake of the client succeeds from now on
    server.recheckObservations()   // its observations end with a protected 4.03
}
```

Its contexts may stay where they are. They open nothing that the policy governs, and give way to newer ones.

`recheckObservations()` returns at once, and without it an observation ends at the next change of its resource. Until
then it gives the client nothing new, but it counts against `maxObserversPerPeer`. Each observation that ends is an
`EndpointEvent.ObserverRemoved` with the reason `ACCESS_REVOKED` or `SECURITY_CONTEXT_GONE`.

### Clients with a token

A server with many devices can trust the issuer of their tokens (CWT) instead of a list of their keys. How to issue one
and what EDHOC needs is in [kcoap-edhoc](../kcoap-edhoc/README.md#tokens-an-issuer-instead-of-a-list). This is the CoAP
server around it:

```kotlin
/** A server that knows its devices by the issuer of their tokens; [config] has the issuer. */
suspend fun tokenServer(
    transport: DatagramTransport,
    scope: CoroutineScope,
    config: EdhocResponderConfig,
    operators: Set<String>,
    clock: Clock = Clock.System,
): CoapServer {
    val contexts = ExpiringContexts(InMemoryContextRepository(), clock) // a context ends when its token does
    // One context for each device, also when it comes back with a new token.
    val oneEach = OneContextPerCredential(contexts, clientOf = { it.verifiedClaims?.subject ?: it })
    val edhoc = EdhocServer(config, crypto, contexts, listener = oneEach)
    val security = CombinedRequestServer(edhoc, OscoreServer(contexts))
    val server = CoapServer(transport, scope, CoapServerConfig(security = security)) {
        resource(".well-known") { add(EdhocResource(edhoc)) }
        resource("valve") {
            access = AccessPolicy { request ->
                val client = request.securityIdentity as? EdhocIdentity
                client?.peerCredential?.verifiedClaims?.subject in operators // what the issuer says
            }
            observable()
            get { CoapResponse.content("open") }
        }
    }
    scope.launch {
        while (true) {
            delay(10.minutes)
            server.recheckObservations() // ends those whose token has expired
        }
    }
    return server
}
```

- **A token is checked during the handshake only.** What ends the client's access at its `exp` is `ExpiringContexts`,
  which `EdhocServer` and `OscoreServer` must both be given. The client then gets the unprotected 4.01 "Security context
  not found" and runs EDHOC again, with a new token if it has one by then.
- **An observation ends when it is asked for**, at the next change of its resource. `recheckObservations()` asks at once,
  so a resource that seldom changes does not keep the observers of old tokens.
- **A renewed token is a new credential**, so without `clientOf` a device has a context and its observations once for each
  token. What the device itself can change in a token, the unprotected headers, makes no new one. If several issuers name
  their devices as they like, use the issuer and the subject together.
- `ExpiringContexts` also goes by the `exp` of a CCS and by the last day of a certificate, and by those of pinned
  credentials. With a `clockTolerance` in `TrustedIssuers`, give it the same one.
- **To revoke a token before it expires**, refuse it in the `ExpectedSubject` of `TrustedIssuers`, by its subject, or by
  its ID if the issuer writes one, and in the access policy, and call `recheckObservations()`.
- On the client's side nothing ends by itself. A device that should not trust its gateway longer than the gateway's
  token says runs EDHOC again at `session.edhoc.peerCredential.verifiedClaims?.expirationTime`.

### Fresh requests

OSCORE keeps a command from being read, changed or processed twice, but not from being late: someone on the path can hold
back "unlock" and deliver it an hour later. A resource that moves something in the real world asks for requests that were
made recently (RFC 9175 §2.3):

```kotlin
class Door {
    var isLocked = true
}

fun ResourceBuilder.lock(door: Door) = resource("lock") {
    freshness = RequestFreshness(within = 30.seconds)
    get { CoapResponse.content(if (door.isLocked) "locked" else "open") }
    put {
        door.isLocked = payloadAsText() == "locked"
        CoapResponse.changed()
    }
}
```

The server answers the first PUT with 4.01 and an Echo value before the handler runs, and `CoapClient` repeats the request
with it: `client.put("$server/lock", "open".encodeToByteArray())` is one call that takes one round trip more. The answer
brings the value for the next request, so a client that goes on within `within` is not asked again.
[ADR 0021](adr/0021-fresh-requests.md) has the reasons for what follows.

- **What it covers.** Every method but GET and FETCH, or those you name:
  `RequestFreshness(30.seconds, setOf(CoapCode.POST))`. It holds for the resources below as well, until one sets its own
  or `RequestFreshness.NotRequired`. In a class, override `CoapResource.freshness`.
- **It takes OSCORE, DTLS or TLS.** A request that nothing protects gets a 4.01 without Echo and never reaches the
  handler, since anyone on the path could add the value. So does every request behind a proxy that ends TLS.
- **How long.** A client has at least three quarters of `within` to come back. A lost message is sent again after up to
  3 seconds, then after up to 6 more: 10 seconds allow for one loss, 30 for two.
- **Since an event.** `resource.expireEchoValues()` refuses every value given out so far. With
  `within = Duration.INFINITE` a request then has to be newer than the last call, for example the last change of a
  configuration. Call it too when a device wakes up whose clock stood still while it slept.
- **It is not replay protection.** A value serves any number of requests while it lasts; OSCORE's replay window keeps one
  from running twice.
- **Large bodies.** Every block of an upload must be fresh, which costs `CoapClient` one round trip per upload at most, and
  Q-Block counts as off for these requests. libcoap 4.3.5b can send such a resource only what fits one message: asked to
  repeat a later block it sends the first one's payload, which kcoap refuses with 4.08.

## CBOR payloads

For CBOR payloads of your own, use [kotlinx-serialization-cbor](https://kotlinlang.org/docs/serialization-cbor.html)
(kcoap does not depend on it, so nothing here compiles this). `CoapResponse.content(Cbor.encodeToByteArray(reading),
ContentFormat.CBOR)` sends a `@Serializable` value, and `Cbor.decodeFromByteArray<Reading>(payload)` reads one. Its API
is experimental, and two things matter when a peer wrote the payload: a decoding failure is a `SerializationException`,
which a handler turns into a 4.00 itself, and a map that repeats a key is accepted with the key's last value.

`kcoap-cbor`, which arrives with `kcoap-edhoc`, is for kcoap's own protocols. It has no floating-point values and maps
no classes; [ADR 0017](adr/0017-own-cbor.md) says why both exist.

## Testing without a network

```kotlin
@Test
fun greets() = runTest {
    val network = InMemoryNetwork(backgroundScope, Random(1))
    network.conditions = LinkConditions(lossRate = 0.3, duplicationRate = 0.1)
    val config = CoapEndpointConfig { timeSource = testScheduler.timeSource }
    val serverTransport = network.attach()
    CoapServer(serverTransport, backgroundScope, endpointConfig = config) {
        resource("hello") { get { CoapResponse.content("Hello") } }
    }
    val client = CoapClient(network.attach(), backgroundScope, endpointConfig = config)
    val address = serverTransport.localEndpoint
    assertEquals("Hello", client.get("coap://${address.host}:${address.port}/hello").payloadAsText())
}
```

With `testScheduler.timeSource` and `backgroundScope`, retransmissions, lifetimes and network latency
all run on virtual time: a test of a 93-second give-up takes milliseconds.
