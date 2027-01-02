# Running a server

This page is for whoever keeps a kcoap server running: what to set before the first client comes, what to watch, how to
stop and start it, and what to do with keys, proxies and new versions. How to write a server is in the
[client and server guide](guide-client-server.md). The examples are compiled and run by `OperatingExamplesTest` in
kcoap-edhoc-oscore and `RenewedCertificateTest` in kcoap-transport-ktor.

kcoap is a library: it reads no configuration file, opens no port you did not ask for, sends nothing about itself
anywhere, and starts no process. Everything below is set in your code, and what the process does when it is told to
stop is yours to say.

## Before the first client

| Decide | Because |
|---|---|
| **Who may do what.** Give the server message security (`CoapServerConfig(security = …)`), which makes every resource refuse requests without it unless its `AccessPolicy` says otherwise | Without `security` the default is `AccessPolicy.Public`: everybody who reaches the port may use every resource ([message security](guide-client-server.md#message-security)) |
| **What happens to pre-shared OSCORE keys at a restart**: new keys each time, or a store for the sequence numbers | A server that starts from zero with the same keys breaks the encryption ([restarts](#oscore-keys-that-outlive-the-process)) |
| **Which address to bind.** On a host with several addresses, bind the one the clients use: `KtorUdpTransport.bind("192.0.2.7", 5683)` | `0.0.0.0`, the default, receives on all of them, but the system chooses the address a UDP answer leaves from, and a client ignores an answer from an address it did not ask (RFC 7252 §5.3.2) |
| **`amplification = AmplificationPolicy.ALL_RESPONSES`** for a UDP server that the Internet reaches | A small request with a forged address must not send a large answer to its victim. It is not the default because a client without Echo (RFC 9175) then gets only small answers ([limits under load](guide-client-server.md#limits-under-load)) |
| **How large the server may get**: the [limits](#size-the-limits) | Their defaults suit some hundred requests a second, and some of them drop what is beyond without an answer |
| **Where logs and metrics go**: [logs](#logs), [metrics](#metrics) | What a limit refuses is an event, not a line in the log |
| **Who starts the process again**, such as systemd or Kubernetes | An endpoint whose socket fails ends and does not come back by itself ([when the endpoint fails](#when-the-endpoint-fails)) |

## Size the limits

Everything a client can make the server keep or do has a bound, so that a flood costs the requests beyond the bound and
not the process. The whole list, with what happens at each, is in
[architecture.md](architecture.md#the-coap-endpoint-as-built). These are the ones a busy server has to raise:

| Limit | Default | Protects | Set it to |
|---|---|---|---|
| `CoapEndpointConfig.maxConcurrentRequests` | 256 | CPU, memory and what the handlers call, such as a database pool | requests per second × how long a handler takes, and some more: 256 handlers of half a second serve 512 requests a second. Beyond it a Confirmable request gets 5.03 and may come again after 2 seconds, and a Non-confirmable one gets nothing |
| `CoapEndpointConfig.maxDeduplicationEntries`, `…PerPeer` | 50 000, 10 000 | memory, against floods from forged addresses. UDP only | see below |
| `CoapEndpointConfig.maxReservedMessageIds` | 262 144 | memory, and RFC 7252 §4.4, which forbids using a Message ID twice within 247 seconds. UDP only | 247 × the messages the server starts per second: notifications, answers that come later than the first ACK, answers to Non-confirmable requests. The default is about 1 000 a second |
| `CoapServerConfig.maxObservers`, `…PerResource`, `…PerPeer` | 10 000, 1 000, 32 | memory, and the burst that one change of a resource sends | the observers you expect; with message security, clients that nothing verified have as many places again, apart. **A client beyond it gets its answer and no notifications**, which RFC 7641 §4.1 allows and few clients notice |
| `ReliableTransportConfig.maxConnections` | 900 | memory and file descriptors. TCP, TLS and WebSocket | the clients connected at once; the process needs as many open files. On native targets [1024 descriptors are the end](platforms.md#udp-and-tcp-sockets-per-target) |
| `InMemoryContextRepository(maxEstablishedContexts)` | 20 000 | memory, against clients that run EDHOC again and again | the clients that keep a session. One evicted has to run EDHOC again |
| `EdhocServer(maxPendingSessions)` | 64 | CPU: each handshake costs key operations | the clients that come at once after a restart ([below](#sessions-made-with-edhoc)) |
| `CoapServerConfig.maxRequestBodySize`, `maxConcurrentTransfers` | 1 MiB, 64 | memory: up to 64 uploads of 1 MiB at a time, and as many answers kept for clients that fetch them in blocks, each until 247 seconds after its last block; with OSCORE, as many again for strangers at public resources, such as the one for EDHOC; with a proxy, as many again for its unverified clients | the largest body you take in memory. Lower it for a server that takes small ones, and take large ones [in pieces](guide-client-server.md#large-files) |
| `CoapEndpointConfig.maxUnfragmentedSize` | 65 535 bytes | memory, on a server with OSCORE: a protected request that a proxy cut into blocks is kept until it is whole, before anybody can tell who sent it, so strangers can fill `maxConcurrentTransfers` places of this size, about 4 MiB with the defaults | the largest protected message your clients send whole; a larger one that comes in a proxy's blocks gets 4.13 |

**Duplicates decide how many requests a second a UDP server takes.** It remembers every Confirmable request for 247
seconds, and every Non-confirmable one for 145, so that a duplicate does not run twice (RFC 7252 §4.5). An answered GET,
PUT or DELETE in clear is forgotten early when room is needed. A request protected by OSCORE, whatever its method, can
be forgotten 45 seconds after its answer, when its client does not send it again any more, since OSCORE refuses a later
copy itself. A POST in clear or over DTLS is kept to the end. What must be kept gets three quarters of the entries, so
the default is enough for about **800 OSCORE requests or 150 POSTs without OSCORE a second**, and from one address and
port for 220 or 40. What comes beyond that is dropped without an answer, and the client sends it again. For 1 000 such
POSTs a second:

```kotlin
val busy = CoapEndpointConfig {
    maxDeduplicationEntries = 330_000 // 1 000 a second × 247 s × 4/3; with OSCORE × 45 s, so 60 000
    maxConcurrentRequests = 1_000
}
```

Each entry holds the answer that was sent, for a duplicate to get it again, so 330 000 answers of 1 KiB take 340 MB.
Requests over TCP, TLS and WebSocket have no Message IDs, and so neither of these two limits.

**The system has a limit of its own.** UDP datagrams wait in the socket's receive buffer. When it is full, Linux drops
datagrams that kcoap never sees, and only the system counts them (`UdpRcvbufErrors` in `nstat -az`). If that number
grows, ask for a larger one with `KtorUdpTransport.bind(receiveBufferSize = 4_000_000)`, and raise `net.core.rmem_max`,
beyond which Linux gives nothing. The default holds about 270 small datagrams, fewer than the acknowledgements of one
notification to a thousand observers.

[Performance](performance.md#thousands-of-devices) has measurements with 10 000 devices, over UDP and TCP: the heap, the
descriptors, and which of these limits they reach.

## Logs

kcoap prints warnings and errors to the console unless you say otherwise. A server gives its records to the logger it
has, and wants to see the lifecycle, too:

```kotlin
KcoapLogging.configure {
    level = LogLevel.INFO
    sink = LogSink { record -> logger.log(record) } // must not block: it runs inside the endpoint
}
```

[logging.md](logging.md) has the tags and levels. Two rules make alerts simple:

- **What a client did wrong is never above DEBUG.** Bad messages, wrong keys and refused requests are
  [events](#metrics), so nobody on the network can fill your log or wake you up through it.
- **ERROR is a fault on this side**: a handler or callback of yours that threw, a transport that failed, or a bug in
  kcoap. **Alert on every ERROR.** WARN is for the next working day, with the exceptions below.

| Line | Level | What to do |
|---|---|---|
| `The datagram transport failed; the endpoint closes` | ERROR | **Wake somebody up** unless the process is started again: this server is gone ([when the endpoint fails](#when-the-endpoint-fails)) |
| `Accepting <scheme> connections failed (<n> in a row); trying again` | WARN | **Alert.** New clients do not get in. Often the process is out of file descriptors. `Accepting <scheme> connections again` at INFO ends it |
| `Refusing connections. …` | WARN | The same on native targets, at the limit of 1024 descriptors |
| `Handler of <path> failed on <method>` | ERROR | A bug in that handler; its client got 5.00 |
| `The security layer failed on a request from …`, `Failed to send the answer to …` | ERROR | Most often your context repository or your sequence-number store threw. While it does, clients get 5.00 |
| `Failed to answer …`, `The access policy of <path> failed …` | ERROR | Most often an `AccessPolicy` of yours threw. Nobody gets in by that: the request gets 5.00, an observation ends |
| `Event listener failed on …`, `Interceptor … failed; dropping …` | ERROR | A bug in your listener or interceptor; an interceptor that throws loses the message |
| `Context … not added: its Recipient ID is in use, or the repository is full` | WARN | A client could not finish EDHOC. If it repeats, raise `maxEstablishedContexts` |
| `Session … failed after message_3`, `Processing … failed` | WARN | An EDHOC listener, credential resolver or store of yours threw or timed out |
| `Sending <n> bytes to … failed: …` | WARN | The system refused a datagram, for example because the route is gone. kcoap sends Confirmable messages again. Alert on many |
| `Refused a WebSocket from …: this listener serves coaps+ws, but it arrived over http` | WARN | The listener stands behind a proxy that ends TLS. Give it `coap+ws` ([proxies](#proxies-load-balancers-and-nat)) |
| `Refused a WebSocket from …: its page is from …` | WARN | A web page of another origin tried to use the server from its visitor's browser and got 403. If it is a page of yours, add the origin that the line names to [`allowedOrigins`](guide-client-server.md#web-pages). Only the first refusal of a listener is a warning, later ones are at DEBUG |
| `The WebSockets plugin takes frames of up to …`, `… queues frames without a limit …` | WARN | At the start: the application's ktor configuration lets one client fill the memory. The line says what to set |
| `Q-Block (RFC 9177) is on …` | WARN | At the start: a reminder of what RFC 9177 §11 advises against |
| `The endpoint's timeSource does not advance with its dispatcher's clock …` | WARN | The configuration has a clock that belongs to a test |

Keys, nonces and plaintexts are never logged, and payloads only as their length unless you switch `payloadDumps` on.
At DEBUG a line may name a client's address and OSCORE identity.

## Metrics

Events say what happened and are there to be counted; `stats()` says what the server holds now. An adapter for the
metrics library you use is short. This one is for Micrometer:

```kotlin
class CoapMetrics(private val registry: MeterRegistry) : EndpointEventListener {
    /** Called on the endpoint's coroutines, so it only counts. */
    override fun onEvent(event: EndpointEvent) {
        when (event) {
            is EndpointEvent.RequestCompleted -> registry.timer(
                "coap.server.requests",
                "method", event.method.toString().substringAfter(' '), // GET of "0.01 GET"
                "resource", event.resourcePath ?: "none",
                "code", event.responseCode?.toString()?.substringBefore(' ') ?: "none", // 5.00
            ).record(event.duration.toJavaDuration())
            is EndpointEvent.LimitReached -> count("coap.limits", "limit", event.limit)
            is EndpointEvent.SecurityRejected -> count("coap.security.rejected", "reason", event.reason)
            is EndpointEvent.MalformedMessage -> count("coap.messages.malformed", "reason", event.reason)
            is EndpointEvent.MessageRejected -> count("coap.messages.rejected", "reason", event.reason)
            is EndpointEvent.ObserverRemoved -> count("coap.observers.removed", "reason", event.reason)
            is EndpointEvent.TransmissionTimedOut -> registry.counter("coap.transmissions.timedout").increment()
            else -> Unit // new events may come
        }
    }

    /** What [server] holds now, read whenever the registry asks. */
    fun bind(server: CoapServer) {
        gauge("coap.handlers", server) { it.endpoint.stats().runningHandlers }
        gauge("coap.exchanges", server) { it.endpoint.stats().exchanges }
        gauge("coap.deduplication.entries", server) { it.endpoint.stats().deduplicationEntries }
        gauge("coap.message.ids", server) { it.endpoint.stats().reservedMessageIds }
        gauge("coap.connections", server) { it.endpoint.stats().connections }
        gauge("coap.observers", server) { it.stats().observers }
    }

    private fun count(name: String, label: String, value: Enum<*>) =
        registry.counter(name, label, value.name).increment()

    private fun gauge(name: String, server: CoapServer, value: (CoapServer) -> Int) {
        Gauge.builder(name, server) { value(it).toDouble() }.register(registry)
    }
}

val metrics = CoapMetrics(registry)
val server = CoapServer(transport, scope, serverConfig, CoapEndpointConfig { eventListener = metrics }) { … }
metrics.bind(server)
```

**Use as a label only what is bounded**: the enums, the method, the response code and `resourcePath`, which is the path
of a resource you defined, never the one a client asked for. A peer's address, a `detail` and a `securityIdentity` are
for a log. `EndpointEvent` has more events than the ones above ([monitoring](guide-client-server.md#monitoring)).

**Each block of an upload is a request of its own**, answered with 2.31 until the last one: a body of 80 KB counts 80
times. Leave the code 2.31 out of rates and durations.

**EDHOC handshakes that are refused** count in `coap.server.requests` as 4.00 of the resource
`/.well-known/edhoc`, or, when the client sent message_3 with its first request (`runCombined()`), in
`coap.security.rejected`. Who was refused and why is in the log at DEBUG. `EdhocServer(eventListener = …)` reports
something else: the limits of the server, and sessions that expired or gave way to others.

| Alert on | It means |
|---|---|
| `coap.server.requests` with `code` 5.00 | A handler or a callback fails; the log says which |
| `coap.limits` with `CONCURRENT_REQUESTS` | Handlers are too slow or too few. Look at the duration in `coap.server.requests` first: something they call may hang |
| `coap.limits` with `DEDUPLICATION_ENTRIES`, `DEDUPLICATION_ENTRIES_PER_PEER`, `MESSAGE_IDS` | Requests or answers are dropped: more traffic than the [limits](#size-the-limits) are made for, or a flood |
| `coap.limits` with `OBSERVERS`, `OBSERVERS_PER_RESOURCE`, `OBSERVERS_PER_PEER` | Clients believe that they observe, and get nothing |
| `coap.limits` with `CONNECTIONS`, `PENDING_CONNECTIONS` | Clients cannot connect |
| `coap.security.rejected` with `VERIFICATION_FAILED`, far above its usual level | Clients whose keys the server does not know, for example after a restart or a rotation, or somebody trying |
| `coap.handlers` near `maxConcurrentRequests` for minutes | The next request may get 5.03 |

These are no reason for an alert:

- `AMPLIFICATION_FACTOR` counts each client that is asked to prove its address, once an hour, and
  `FRESHNESS_CHALLENGE` and `REQUEST_NOT_FRESH` each client that is asked to prove that it is live.
- `coap.deduplication.entries` stays at its bound on a busy server, since old GETs only leave when room is needed.
  `DEDUPLICATION_ENTRIES` says when that hurts.
- `coap.observers.removed` and `coap.transmissions.timedout` go up when clients lose their network.

**Health checks.** `server.endpoint.closeCause` is null as long as the endpoint runs, which answers a liveness check
from inside the process. From outside, `CoapClient.ping` tells whether the server answers at all, over any transport,
and a GET of a small resource with `AccessPolicy.Public` whether its handlers run. Kubernetes has no probe for UDP, so
serve one of these on the HTTP port that serves the metrics.

## Stop

`server.close()` cancels the handlers that run, forgets the observers and closes the endpoint. Let the handlers finish
first, for a while:

```kotlin
/** Runs until the process is told to stop, and returns true then; false when the endpoint failed. */
suspend fun run(server: CoapServer): Boolean {
    Runtime.getRuntime().addShutdownHook(Thread { runBlocking { stop(server) } }) // SIGTERM
    return server.endpoint.awaitClosed().reason == CoapException.Reason.CLOSED
}

/** Lets the handlers that run finish, for [patience] at most, and closes [server]. */
suspend fun stop(server: CoapServer, patience: Duration = 10.seconds) {
    withTimeoutOrNull(patience) {
        while (server.endpoint.stats().runningHandlers > 0) delay(50.milliseconds)
    }
    server.close()
}
```

The server goes on taking requests while it waits, so take it out of DNS, the directory or the load balancer first if
others can take over. Give the process longer than `patience` before it is killed (`TimeoutStopSec`,
`terminationGracePeriodSeconds`): closing the connections takes some seconds more, for what is queued for them.

What clients see:

| Client over | What happens |
|---|---|
| UDP | Nothing tells them. A request that was not acknowledged is sent again for up to 45 seconds, so a restart that takes less loses few of them. One that was acknowledged and not answered fails with the client's own timeout |
| TCP, TLS, WebSocket | Requests whose handler was cancelled get 5.03, then a Release and the end of the connection (RFC 8323 §5.5). The next request opens a new one |
| Observations | They are gone. Over a connection the client notices. **Over UDP nothing tells it**: a kcoap client registers again once the last state is older than its Max-Age, 60 seconds unless the resource says otherwise, and hears of no change until then. Other clients may wait for ever |

A restarted server has also forgotten which requests it has seen. A POST that ran, but whose answer was lost in the
restart, comes again and runs again. Where that matters, let the client send an identifier with it that the handler
remembers.

### When the endpoint fails

When the UDP socket fails, for example because its network interface went away, the endpoint ends with
`TRANSPORT_FAILED` and everything on it fails. It does not open a new one by itself, since only the application knows
whether the address is still the right one. If it is, give the endpoint a transport that opens the next socket when one
fails. The server goes on then, with its keys and its observers:

```kotlin
val transport = ReopeningTransport.open { KtorUdpTransport.bind(port = 5683) }
```

Otherwise the simplest is to end the process and let the supervisor start it again:

```kotlin
fun main() = runBlocking {
    val server = startServer(this)
    if (!run(server)) exitProcess(1)
}
```

A TCP, TLS or WebSocket listener that fails to accept a connection does not end the endpoint. It tries again, with
longer pauses, and warns in the log.

## Restart

### OSCORE keys that outlive the process

**With `ServerRederivation`** there is nothing to store or to restore. The first request of each client after a restart
gets a 4.01 with which the two agree on new keys, for one more round trip. It counts as `FRESHNESS_CHALLENGE`, and the
client answers it by itself. Observations are gone, as after any restart, until the clients register again. A client belongs
to one running server at a time: two servers with the same parameters, behind a load balancer or during a rolling
update, take the context away from each other. Give each server clients of its own.

**With a `SecurityContext` of your own** the keys stay the same after a restart, so the server has to go on with its
sequence numbers, or it encrypts twice under one nonce and gives the plaintexts away.

- **Give the context a durable store.** kcoap-oscore has [recipes](../kcoap-oscore/README.md#writing-a-durable-store).
  It writes once per 64 messages that take a number, before it uses them, and a restart skips up to 64.
- **Put the store on a disk that survives the restart**: a container's own file system does not. When the store has lost
  its data, kcoap cannot tell that from a new client and starts from zero.
- **Never restore it from a backup**, with a snapshot of the machine or otherwise. An old number is a number used twice.
  If you cannot rule it out, give every client new keys.
- **One process at a time.** Two processes with the same keys use the same numbers. Stop the old one before you start
  the new one (`strategy: Recreate` or a StatefulSet in Kubernetes, never a rolling update), and give each of several
  servers contexts of its own.
- **The first request of each client gets an Echo challenge** (RFC 8613 Appendix B.1.2), counted as
  `FRESHNESS_CHALLENGE`, since the server no longer knows which requests it has seen. kcoap's client answers
  it by itself; it costs one round trip.

### Sessions made with EDHOC

They live in memory and end with the process. Each client learns it from a 4.01 to its next request, and runs EDHOC
again. After a restart all of them do that at once. `EdhocServer` keeps 64 handshakes at a time and, once half of these are
taken, asks clients over UDP to prove their address first. The others are refused with an error and have to try again
later, so let clients wait a random time before they do, and raise `maxPendingSessions` if thousands come back together.
A client that observed something has to register again after the handshake, which `observeWithRetry` does with its
`renewKeys` ([observing for good](guide-client-server.md#observing-for-good)).

## Proxies, load balancers and NAT

**A proxy that ends TLS** stands in front of kcoap on native targets, for `coaps+ws`, and wherever you prefer to keep
the certificate there ([which, and how](platforms.md#terminating-tls-in-front-of-kcoap)).

- Bind the listener where only the proxy reaches it, and give it the plain scheme (`coap+tcp`, `coap+ws`).
- The proxy sees everything that TLS protected. Requests that it must not read or change need OSCORE.
- Every client has the proxy's address, in logs and in access policies: authorize by OSCORE or EDHOC identity. kcoap
  does not read the PROXY protocol. Where a `KtorWebSocketListener` is mounted in your own ktor application, ktor's
  `XForwardedHeaders` plugin gives it the address from the HTTP header; install it only if no request can come past the
  proxy.
- A `coap+ws` server that strangers reach needs a proxy without TLS too. Set a send timeout in it, because ktor's CIO
  engine keeps the socket of a client that never reads, outside `maxConnections`. On native targets also limit its
  connections: one that never becomes a WebSocket does not count, and about a thousand sockets end the process
  ([sockets](platforms.md#udp-and-tcp-sockets-per-target)).
- For [web pages](guide-client-server.md#web-pages) that the proxy serves under the same name, it has to pass the browser's
  `Host` on, or the pages are refused until `allowedOrigins` has their origin.
- The limits per connection still count per client, as long as the proxy opens one connection for each. For one that
  brings all clients on one connection, raise `maxConcurrentRequestsPerConnection`.
- Proxies close connections that are quiet, nginx after one minute for HTTP. Raise that time for clients that observe,
  or set `ReliableTransportConfig.keepAliveInterval` below it, on either side.

**Load balancers.** What a server knows about a client is in one process: security contexts, observations, uploads in
progress and requests seen. kcoap does not share it between processes. A balancer for UDP must therefore send all
datagrams from one address and port to the same server, and a client whose address changes ends up at another one, which
does not know it. To spread clients over several servers, it is simpler to give each client a server by name.
Connections over TCP, TLS and WebSocket stay where they are; a client that connects again may need a new EDHOC handshake.

**NAT.** A router forgets a UDP client that was quiet for a while, often after 30 seconds to 5 minutes. Then:

- Notifications no longer reach it, and neither side is told. The server finds out with the next Confirmable
  notification: at least one every 24 hours, and one after 100 others. Set `confirmableNotificationInterval` or
  `maxNonConfirmableNotifications` in `CoapServerConfig` lower to forget such observers sooner. A kcoap
  client registers again once the last state is older than its Max-Age, but not before 65 to 75 seconds, and each
  notification puts that off. So a short Max-Age helps with a router that waits longer than that. With one that forgets
  sooner, use TCP with `ReliableTransportConfig.keepAliveInterval` on the client.
- The client's next request comes from another port, and is another client to the server, except for OSCORE: its context
  does not depend on the address.
- Clients behind NAT that have to be reached are better off with TCP or WebSocket, and with a `keepAliveInterval` below
  the router's time.

### A CoAP proxy for devices

A server with a [`ForwardProxy`](guide-client-server.md#a-proxy-for-other-servers) sends requests for others, from
inside your network. Before the first client comes:

- **Read the list in `ProxyTargets` as an attacker would.** Each address in it, on the listed ports, is one that
  everybody who reaches the proxy can talk to. Take out the router, the gateway's own address in that network and every
  service that trusts its neighbours with `except(...)`.
- **For a target with a name, give `within`**, the network it has to be in. Without it, whoever answers for that name in
  DNS decides where the requests go: loopback, link-local and multicast addresses are refused all the same, but the rest
  of your network is not.
- **List every address and name of the proxy in `addresses`**, with every scheme and port. A request to one that is
  missing is refused. If the policy permits it, the proxy asks itself: then the server's own resources take the client
  for one inside the network, with the proxy's address. Where TLS ends in front of kcoap, list the address in front,
  with its secure scheme, and not the plain one behind it. A request may leave out its host or port when they are those
  it was sent to; with two ports of one scheme, or two IPv4 addresses, the proxy cannot tell which, and answers 4.00.
- **Behind another proxy or NAT all clients share an address**, and so the 16 places of one client over UDP. An IPv6
  client is its network, the first 64 bits of the address, as it may use any address in there. Clients on
  TCP, TLS and WebSocket count per connection. When strangers reach the proxy, limit the connections per address in
  front of it: kcoap has a limit for all of them only. Observers count per connection too, and over UDP per address and
  port (`maxObserversPerPeer`, as for the server's own resources).
- **Set `maxResponseBodySize` to what your devices have**, above all on a slow network. The proxy fetches a body as a
  whole before the client gets its first block, so one request of a few bytes may cost the devices' network 256 KiB,
  also when the client asks for one block of it.

| Limit (`ForwardProxyConfig`) | Default | Beyond it |
|---|---|---|
| `maxExchanges` | 128 | the oldest request of the client with the most makes room, or the new one gets 5.03. The one that makes room gets 5.03 too, or 5.04 if it is a POST or PATCH that went out: it may have run. Keep it below the server's `maxConcurrentRequests`, so that the proxy's own resources still answer |
| `maxExchangesPerClient` | 16 | 4.29 |
| `maxExchangesPerOrigin` | 8 | the same as `maxExchanges`, among the requests to that server. A device that is off holds each for up to 2 minutes, which is what this is for; a fast server behind the proxy wants more |
| `maxUnverifiedExchanges` | 32 | OSCORE requests over UDP, whose sender could not be checked, get 5.03 or give way. Without `verifiesClientAddresses` every request over UDP is one of these |
| `maxObservations`, `maxObservationsPerOrigin` | 512, 128 | one that was silent for a day makes room, or else the oldest one of the client with the most, which ends with 5.03. Otherwise the new client gets its answer and no notifications, or 5.03 under OSCORE, where the proxy cannot take "observe" out of the request |
| `maxUnverifiedObservations` | 128 | the same, for the clients of `maxUnverifiedExchanges`, which never take the place of another one |
| messages, no setting of its own | a quarter of `maxReservedMessageIdsPerPeer` and of `maxReservedMessageIds` of the upstream endpoint | 4.29 with the time to wait, up to 247 seconds, for a client that has caused so many messages to one server, or to all. Each block is a message. OSCORE requests from addresses that could not be checked have one quarter together, and get 5.03 |
| `maxResponseBodySize` | 256 KiB | 5.02 |

With these defaults the proxy keeps up to 32 MiB of answers and 32 MiB of notifications, besides the uploads that
`maxRequestBodySize` and `maxConcurrentTransfers` bound for every server. The clients of `maxUnverifiedExchanges` have
transfers and observers of their own, as many again as those settings allow.

**What to count:** `EndpointEvent.LimitReached` with `PROXIED_EXCHANGES`, `PROXIED_EXCHANGES_PER_CLIENT`,
`PROXIED_EXCHANGES_PER_ORIGIN`, `PROXIED_OBSERVATIONS` and `PROXIED_MESSAGES_PER_CLIENT`; `EndpointEvent.ProxyLoop`,
where many mean that requests go round in a circle, through a server behind the proxy that asks the proxy again; and
`proxiedExchanges` and `proxiedObservations` in `CoapServer.stats()`. Why a request was not forwarded is in the log at
DEBUG, with the host; clients are told 5.05 and nothing else. At that level the log also has the paths that clients ask
for, as in [every server](logging.md#what-the-levels-follow), except under OSCORE.

**What a forged address can still do.** A client over UDP shows its address before anything is forwarded for it, but not
one that sends OSCORE messages: it must not act on a question that is not protected. Anybody can write an OSCORE option,
so a request that is sent with somebody else's address has the server's answer sent there. An answer without
protection that is much larger than the request becomes a short 5.02, sent once, unless `amplification` is `OFF`. One
with protection goes on, whatever its size, so a server that answers a replayed message with a large one is of use to
an attacker. DTLS, or `maxUnverifiedExchanges = 0` where no client uses OSCORE over plain UDP, ends that.

**What the devices see:** one client, the proxy. Their limits for one client hold for everybody behind it. A device with
kcoap's defaults takes 32 observers from it (`maxObserversPerPeer`) and 8 handshakes of EDHOC in progress
(`EdhocServer(maxPendingSessionsPerPeer)`), so one client can keep the others from observing or from getting keys. Raise
both on devices behind a proxy. Clients that observe the same thing without OSCORE need only one place.

Nor can a device tell who goes on with a handshake. It knows it by the identifier C_R alone, by default a random byte
with 48 possible values, and a wrong message ends it. So somebody who sends all 48 through the proxy, for which a forged
address is enough, ends every handshake in progress. Give devices behind a proxy an `EdhocResponderConfig` with

```kotlin
connectionIdentifiers = ConnectionIdentifierProvider { crypto, _ -> ConnectionIdentifier(crypto.randomBytes(6)) }
```

which nobody guesses. Each request of the client under the new keys is 5 bytes longer then. Somebody who reads the
messages between the client and the proxy sees the identifier, and can still end the handshake.

**When a device was restarted**, it has forgotten its observers, and over UDP nobody is told. The proxy registers again
when a client asks for the same thing after the last notification's Max-Age. Clients with kcoap do that by themselves
([observing for good](guide-client-server.md#observing-for-good)), as without a proxy.

**To stop**, close the server first and then the upstream endpoint, which is yours.

## Rotate and revoke keys

kcoap renews no key on a schedule (EDHOC_KeyUpdate is not used for OSCORE contexts yet). Keys from EDHOC end with the
credential of the peer if the server has [`ExpiringContexts`](guide-client-server.md#clients-with-a-token), and
otherwise not by themselves. Those of a `ServerRederivation` are new after each restart, from the same Master Secret.
What to do for each kind:

| Key | Change it | Without a restart |
|---|---|---|
| **OSCORE, pre-shared, in a `ServerRederivation`** | `add` the parameters with the new Master Secret, **with a Recipient ID of its own**, move the client over and `remove` the old Recipient ID. Or `add` them with the same one: from then on the server takes the new Master Secret only | yes |
| **OSCORE, pre-shared, in a context of your own** | Derive a second context from the new Master Secret, **with a Recipient ID of its own**, and `add` it to the repository. Move the client over, [as below](#move-a-client-to-a-new-key), its observations included. Remove the old context once `RequestCompleted.securityIdentity` shows the new one. With the same Recipient ID, a client that sends no ID Context would find neither of the two | yes |
| **OSCORE, from EDHOC** | The client runs EDHOC again and gets new keys. `InMemoryContextRepository(maxEstablishedContexts, establishedLifetime)` sets how long a session may live at most | yes |
| **The server's EDHOC credential** | Give the clients the new credential beside the old one first, then start the server with it. `EdhocResponderConfig` is fixed once it is built | no |
| **What clients the server trusts** | Your `CredentialResolver` decides at each handshake, so it can read a list that changes. Sessions that exist go on: revoke them, too | yes |
| **A device's token** | Issue a new one for the same subject before the old one expires, and let the device run EDHOC again with it. Without `ExpiringContexts` an old token's session goes on ([clients with a token](guide-client-server.md#clients-with-a-token)) | yes |
| **The key of the tokens' issuer** | Give `TrustedIssuers` the new key beside the old one, as two `CwtIssuer`s with one name, before the issuer signs with it. Take the old key out when the last token under it has expired, and at once if somebody else has it: then remove the sessions, too. `TrustedIssuers` is fixed once it is built, so a change without a restart takes a `CwtValidator` of your own that asks the current one | no |
| **The certificate for `coaps+tcp`** | Renew it in the key manager, as below. Connections that are open keep the one they have | yes |
| **The authorities for client certificates** | `TlsServerConfig` is fixed once the listener is bound | no |

`TlsIdentity(keyStore, password)` takes the keys as they are at that moment. A certificate that is renewed every few
weeks wants a key manager that can change:

```kotlin
/** Asks [current] at each handshake, so that a renewed certificate serves the next connection. */
class RenewableKeyManager(@Volatile var current: X509ExtendedKeyManager) : X509ExtendedKeyManager() {
    override fun chooseEngineServerAlias(type: String?, issuers: Issuers, engine: SSLEngine?): String? =
        current.chooseEngineServerAlias(type, issuers, engine)

    override fun getCertificateChain(alias: String?) = current.getCertificateChain(alias)
    override fun getPrivateKey(alias: String?) = current.getPrivateKey(alias)

    // The rest is for clients and for TLS on sockets, neither of which a listener of kcoap asks for.
    override fun chooseServerAlias(type: String?, issuers: Issuers, socket: Socket?): String? = null
    override fun chooseClientAlias(types: Array<out String>?, issuers: Issuers, socket: Socket?): String? = null
    override fun getServerAliases(type: String?, issuers: Issuers): Array<String>? = null
    override fun getClientAliases(type: String?, issuers: Issuers): Array<String>? = null
}

private typealias Issuers = Array<out Principal>?

val keys = RenewableKeyManager(TlsIdentity(keyStore, password).keyManager)
val listener = KtorTlsListener.bind(TlsServerConfig(TlsIdentity(keys)), port = 5684)
// after each renewal:
keys.current = TlsIdentity(renewedKeyStore, password).keyManager
```

### Move a client to a new key

A client with a pre-shared key asks a `ClientContextResolver` for the context of each request, so it can change without
a restart:

```kotlin
val keys = MutableStateFlow(oldContext)
val client = CoapClient(
    KtorUdpTransport.bind(),
    scope,
    CoapClientConfig { security = OscoreClient(ClientContextResolver { _, _ -> keys.value }) },
)
scope.launch {
    keys.collectLatest { client.observe(uri).collect { show(it) } } // registers again under each new key
}
// once the server has the new context, too:
keys.value = newContext
```

An observation stays with the key that it began with. If the server removes that context, the observation ends without a
message, since nothing can protect one any more. The client learns it when it registers again after the Max-Age, and the
flow fails with `UNVERIFIED_RESPONSE`. So the client registers under the new key first, as `collectLatest` does here, and
only then the server removes the old context.

### A key in the wrong hands

**A key that got into the wrong hands** is not rotated but revoked, at once: withdraw the client's right in the access
policy, end its observations, and remove its context. The steps, and why in this order, are in
[Revoking a client](guide-client-server.md#revoking-a-client). Remove its credential from what the resolver accepts as
well, or it comes back with the next handshake.

## Upgrade

- **Use one version for all modules**, by [`kcoap-bom`](../kcoap-bom/README.md).
- **Read the changelog for every version you pass**, "Security", "Changed (breaking)" and the migration notes.
  Before 1.0 a minor version may change the API, defaults and behaviour; a patch only fixes
  ([versioning](versioning.md)).
- **Servers and clients may have different versions.** What goes over the wire follows the RFCs, and a change there is
  in the changelog.
- **Stop the old server before the new one starts** if clients have pre-shared OSCORE keys ([above](#restart)), with a
  store or without.
  Everything else that a restart forgets, an upgrade forgets.
- **Hear of vulnerabilities**: watch the repository on GitHub for security advisories (Watch, Custom, Security alerts).
  [SECURITY.md](../SECURITY.md) says which versions get fixes, and which libraries kcoap brings with it. On Linux native
  OpenSSL is linked into your binary: updating the system does not update it, a new build does. One weakness there is
  not fixed yet: [ES384 signatures](../SECURITY.md#not-fixed-es384-signatures-on-linux-native).
