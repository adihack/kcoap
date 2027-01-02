# kcoap-coap

The CoAP endpoint stack, with client and server APIs for CoAP over UDP and over reliable transports (TCP,
WebSockets; RFC 8323). Common Kotlin, no I/O of its own: transports plug in through `kcoap-transport`.

It builds on [kcoap-coap-message](../kcoap-coap-message/README.md), CoAP's wire vocabulary (the message
model, options, URIs, link format, the codecs and the message-security SPI), and depends on it with `api`:
an application that depends on kcoap-coap gets both, and imports the model from `dev.kcoap.coap`.

## Packages

| Package | What |
|---|---|
| `dev.kcoap.coap.stack` | `CoapEndpoint`, its config (`CoapEndpointConfig { ... }` or its `Builder`) and `TransmissionParameters`, `TokenGenerator`, `MessageInterceptor`, `EndpointEvent`, `ReopeningTransport`, `CombinedTransport` (several links in one endpoint), `CoapException` (how an exchange failed, with its `Reason`); internally the exchange layer, the `PeerLink` seam with `DatagramLink` (on the sans-IO `UdpMessaging`) and `ConnectionLink` (on the sans-IO `ReliableMessaging`) |
| `dev.kcoap.coap.server` | `CoapServer`, `CoapResource`, `ObservableResource`, `RequestContext`, `ResourceAttributes`, the `ResourceBuilder` DSL |
| `dev.kcoap.coap.client` | `CoapClient`, `CoapClientConfig` (`CoapClientConfig { ... }` or its `Builder`), `observeWithRetry`, `EndpointResolver`, `ObserveCancellation` |

```kotlin
val server = CoapServer(KtorUdpTransport.bind(port = 5683), scope) {
    resource("hello") { get { CoapResponse.content("Hello") } }
}
val client = CoapClient(KtorUdpTransport.bind(), scope)
println(client.get("coap://127.0.0.1/hello").payloadAsText())
```

More in `docs/guide-client-server.md`.

## Implemented

The stack follows RFC 8613 Figure 1: application, then request/response (tokens, Observe, Block-wise),
then message security (OSCORE through the SPI), then messaging, then the transport.

- **One endpoint, a link per peer** ([ADR 0005](../docs/adr/0005-peer-link-seam.md)): `CoapEndpoint`
  runs one exchange layer over a `DatagramTransport`, `Connector`s and `ConnectionListener`s in any
  combination, through an internal link per peer chosen by the kind of `Endpoint`, so Block-wise, Observe,
  Q-Block, Echo, the access policy and message security are the same code on every transport. What differs
  is what a link can do (Resets, message types, ordering) and its message size. A peer the endpoint has no
  transport for fails with `CoapException.Reason.TRANSPORT_UNAVAILABLE`. `ExchangeConformanceTest` runs one
  suite over both kinds of link.

- **Messaging, RFC 7252 §4** (`UdpMessaging`, sans-IO): Message IDs not reused towards a peer within
  EXCHANGE_LIFETIME; retransmission with exponential back-off from a random initial timeout inside
  MAX_TRANSMIT_SPAN; deduplication over EXCHANGE_LIFETIME / NON_LIFETIME answering duplicate CONs with
  the same ACK or RST; Empty ACKs for slow requests; RST for CoAP ping, reserved codes and malformed
  CONs, silent drop for malformed NONs and invalid ACK/RST; NSTART per peer, with Non-confirmable
  requests holding their slot at PROBING_RATE; failing instead of retransmitting across ended DTLS
  sessions (§9.1.1). All parameters in `TransmissionParameters`.
- **Exchanges, RFC 7252 §5.2–5.3**: random 8-byte tokens from the platform CSPRNG, where the token is what
  stops off-path response spoofing (§5.3.1); sequence-number tokens from zero on each DTLS session and TLS
  connection (`coaps+tcp`, `coaps+ws`), where only the peer can answer and a count binds each response to
  its request better than chance (RFC 9175 §4.2); matching by peer `Endpoint` equality and token; piggybacked,
  separate and Non-confirmable responses; requests that want none (`CoapClient.send`, No-Response of 26, RFC 7967
  §2.1), which end with their ACK or once sent; response timeouts; cancellation through coroutines; the
  message-security SPI around each message. A separate response is answered only after it was verified
  and its critical options checked: one with an unknown critical option gets a Reset and fails the
  request (§5.4.1). For Q-Block (RFC 9177) exchanges can take several responses on one token into a
  per-body inbox, and a body lease holds one NSTART slot for a whole Non-confirmable body.
- **Response cache, RFC 7252 §5.6** (off by default, `CoapClientConfig.responseCache`,
  [ADR 0020](../docs/adr/0020-response-cache.md)): 2.05 responses to GET and FETCH kept in memory and served while
  Max-Age lasts, then validated by ETag with a 2.03; the client's own writes and the notifications it gets make what is
  kept of a resource doubtful; a cache per security context; bounded in number and bytes. Per request,
  `CoapRequest.bypassesCache`; for all, `CoapClient.clearCache()`. How to use it:
  [guide](../docs/guide-client-server.md#caching-responses).
- **Q-Block client, RFC 9177** (off by default, `CoapClientConfig.qBlock`): a probe of
  `/.well-known/core` per server, kept by the endpoint for all its clients, or `ASSUME_SUPPORTED`;
  Q-Block1 uploads and Q-Block2 downloads in NON bursts of MAX_PAYLOADS with 2.31, Continue, 4.08 lists
  and requests for missing blocks, Confirmable bodies in lock-step, back to back on TCP and WebSockets
  (`onReliableTransports`); observations with a Q-Block2 notification body per change (§4.5); RFC 7959
  for No-Response, protected requests and observations (unless `withMessageSecurity`, which needs a
  security layer that takes several responses to one request and the blocks of a notification body in any
  order, as kcoap-oscore's does) and servers that reject Q-Block. How to turn it on:
  [guide](../docs/guide-client-server.md#q-block-rfc-9177).
- **Q-Block server, RFC 9177** (off by default, `CoapServerConfig.qBlock`): Q-Block1 uploads assembled
  from NON bursts with a 2.31 per set and 4.08 lists of missing blocks, Confirmable ones block by block;
  responses to requests carrying Q-Block1 or Q-Block2 sent as Q-Block2 bodies in sets of MAX_PAYLOADS,
  Continues and requests for missing blocks served from a cache, an ETag per body and Size2; back to back
  on TCP and WebSockets; partial and cached bodies bounded per peer and in all, and the client's address
  checked before each burst (RFC 9175 §2.4).
- **Server**: resource tree by Uri-Path with template methods (`handleGet` … `handleIPatch`, 4.05 by
  default) or a DSL; 4.04; 4.02 with a diagnostic for unrecognized critical options, wrong lengths, strings that are
  no UTF-8 and repetitions (§5.4.1, §5.4.3, §3.2, §5.4.5), rejection for NON; 4.15 for a FETCH, PATCH or iPATCH body
  without Content-Format (RFC 8132 §2.3.1); 4.06 for Accept (§5.10.4); 5.05 for
  Proxy-Uri / Proxy-Scheme (§5.10.2) unless the server is a proxy; an error a handler throws as
  `CoapResponseException`, from however deep in the application, sent as if returned, and a bare 5.00 for any other
  exception; conditional-request helper (§5.10.8);
  a GET or FETCH that names the ETag of its 2.05 answered with 2.03 Valid, notifications included (§5.10.6.2, RFC
  7641 §4.3.2), with `RequestContext.etagOf` for handlers without a version of their own;
  `/.well-known/core` with `rt`, `if`, `ct`, `sz`, `title`, `obs`, `osc` and RFC 6690 §4.1 filtering;
  No-Response (RFC 7967); the request context, the server's application model, with the `method`, `path`,
  `query`, `options` and `payload`, the peer, its `PeerIdentity` and the `SecurityIdentity`, and without
  the messaging-layer fields (its `message` is `@InternalKcoapApi`). A request body is bounded by
  `CoapServerConfig.maxRequestBodySize`, the counterpart of the client's `maxResponseBodySize`.
- **Access control** ([ADR 0008](../docs/adr/0008-fail-closed-message-security.md)): an `AccessPolicy` per
  resource (`Public`, `MessageSecurityRequired`, `Authenticated` or the application's own), inherited down
  the tree, `CoapServerConfig.defaultAccess` (`MessageSecurityRequired` with message security, else
  `Public`), asked before any work for the request; 4.01 or 4.03, protected when the request was; missing
  paths refused like their nearest ancestor; `/.well-known/core` filtered per caller.
- **Observe, RFC 7641**: one server observer per endpoint and token, replaced or cancelled only by its own
  message-security identity (another identity's registration is answered without Observe), 24-bit
  sequence numbers, at
  most one outstanding notification per client (NSTART) with superseding at the next timeout (§4.5.2),
  NON notifications rate-limited with a CON at least every 24 hours and after at most 100 of them
  (`CoapServerConfig.maxNonConfirmableNotifications`), observers removed on RST, timeout,
  non-2.xx notification, deregistration, ended session and resource removal, each reported as
  `EndpointEvent.ObserverRemoved` with a `Reason` fit for counting and an optional `detail`; client
  observations shared per target resource (§3.1), for a FETCH per body too (RFC 8132 §2), ordered by §3.4, cancelled
  by deregistration or by forgetting, on a connection always by deregistration, also before the first response
  (RFC 8323 §7.4). A large notification whose download fails is replaced by the newest one or asked for again, and
  only the fifth failure in a row ends the observation. Over UDP it registers again on its token when the state is older
  than its Max-Age (§3.3.1, `CoapClientConfig.renewObservations`) or the network changed
  (`CoapEndpoint.networkChanged`), and fails when no answer comes; `observeWithRetry` begins again after that
  ([ADR 0030](../docs/adr/0030-observations-that-recover.md)).
- **Block-wise, RFC 7959**: client Block1 uploads following the server's preferred size and the 4.13
  hints, Block2 downloads with ETag checks and restarts, one block alone for a request that names it (§2.4), early
  negotiation when `CoapClientConfig.preferredBlockSize` is set, for observations too, Size1/Size2; server atomic
  Block1 assembly with 2.31 / 4.08 / 4.13 + Size1, Block2 from a cached representation with an ETag (a SipHash-2-4
  under a random key of the server where the handler sets none), also
  for notifications (§2.6), both shared fairly between clients; If-None-Match on the first block only (§2.10);
  block sizes from the link's limits: the transport's `maxDatagramSize` over datagrams, the peer's
  Max-Message-Size on a connection.
- **Bodies in pieces** ([ADR 0032](../docs/adr/0032-bodies-in-pieces.md)), for files that neither side should hold in
  memory: a `BodySource` is read block by block as it goes out, for any number of peers at once (`CoapClient.put`, `post`,
  `request`, `CoapResponse.content`), and a `Flow` takes what comes in at the pace of its collector
  (`CoapClient.download`, `putStreamed`, `CoapResource.handleStreamed`). With Q-Block too, within a window over datagrams;
  what is taken in pieces on a connection comes with Block1 and Block2. How to use them:
  [guide](../docs/guide-client-server.md#large-files).
- **RFC 9175 Request-Tag**: requests other than GET that ask one resource for something at the same time, from any client
  of the endpoint, carry a tag each but for the first, so neither their bodies nor their answers mix (§3.5.2). A request
  that runs alone carries none, unless the one before it did not conclude, which one that wants no response never does:
  a block that arrives late stays out of the next body, under message security for as long as the endpoint lives
  (§3.5.1). The server keeps bodies and answers apart by it, and refuses an upload in which one block comes twice with
  different bytes. A GET with a body always has a tag: a server may read that body, and nothing else tells the request
  apart from the other GETs of the resource, which carry none.
- **Outer Block-wise of proxies** (RFC 8613 §4.1.3.4.2, [ADR 0022](../docs/adr/0022-outer-blocks.md)): a protected
  message that a proxy without a security context cut into blocks is put together before message security sees it, by
  the server and by the client, up to `CoapEndpointConfig.maxUnfragmentedSize` bytes. Nobody has authenticated these
  blocks, so on the server they have `maxConcurrentTransfers` places of their own. Lower both on a device with little memory.
- **Forward proxy** (RFC 7252 §5.7.2, RFC 8768, [ADR 0026](../docs/adr/0026-forward-proxy.md)), both halves off by
  default. `CoapClientConfig.proxy` sends a client's requests through a proxy and keeps what it knows about a server per
  server. `CoapServerConfig.proxy` makes a server forward requests over UDP to the servers its `ProxyPolicy` permits;
  there is no policy by default. Block-wise, tokens and transports are each side's own, one observation serves all
  clients that ask for the same thing, protected requests go on as they are, and Hop-Limit ends a loop. Requests,
  observations and messages are shared out between clients. It has no cache.
  How to set it up is in the [guide](../docs/guide-client-server.md#a-proxy-for-other-servers).
- **RFC 9175 Echo**: a request answered by a 4.01 with Echo is repeated with the value, at most twice and never with the
  value it just had, under message security only after a verified one; the blocks of an upload go on with it, and a value
  that came with another response goes into the next request. A value returns only to the connection, DTLS session or
  security context it came from (§2.3). The security layer can answer with a challenge instead of the resource (RFC 8613
  Appendix B.1.2).
- **Fresh requests** (RFC 9175 §2.3, [ADR 0021](../docs/adr/0021-fresh-requests.md)): a resource with a
  `RequestFreshness` answers a protected request, or block, without a recent Echo value with 4.01 and one, so that a
  command an attacker held back does nothing when it arrives late. A success brings the value for the next request. An
  unprotected request gets a bare 4.01.
- **Verified responses**: the client acts only on responses its security layer verified
  (`ResponseVerification`), and drops one that comes while a request is still being protected, which a peer that
  knows the token can send; an unverified error to a protected request fails it with
  `CoapException.Reason.UNVERIFIED_RESPONSE` and is ignored by an established observation. Against amplification the
  server verifies a client's address before a response larger than three times its request (§2.4 item
  3, §2.6): a client that neither OSCORE nor DTLS authenticated, on a datagram transport, gets a 4.01
  with an Echo value instead, piggybacked or Non-confirmable, and returning the value verifies the
  address for an hour. `CoapServerConfig.amplification` checks Q-Block2 bursts by default, every
  response with `ALL_RESPONSES` (which also sends separate responses to an unverified address
  Non-confirmable, and keeps each POST's or PATCH's response for its repeat), or nothing.
- **Interceptors, events and stats**: a `MessageInterceptor` chain at the wire, and an `EndpointEventListener`
  (combined with `+`) for what has no message of its own: retransmissions, timeouts, Resets, duplicates, malformed
  and rejected messages, responses the client rejected because they failed verification (`ResponseRejected`), each
  request a server finished (`RequestCompleted`: inner method and code, the resource's path in the tree, the
  security identity and the duration), those message security stopped and those that were not fresh
  (`SecurityRejected`), bounds reached, connections, Q-Block and observer changes. Every `reason` is a
  bounded enum to count by; a `detail` is text for a log, which may hold what a peer sent.
  `CoapEndpoint.stats()` and `CoapServer.stats()` read, without a lock, what is held now: exchanges, running
  handlers, transmissions, deduplication entries, reserved Message IDs, connections, observers, Block-wise and
  Q-Block bodies. Rejected input from a peer is logged once, at DEBUG and without a stack trace
  ([logging](../docs/logging.md)).
- **Errors**: every runtime failure of a `CoapClient`, `CoapEndpoint` or `CoapServer` call is a
  `CoapException`, whose `Reason` says what failed and whose cause is the lower layer's exception: the peer
  (`TRANSMISSION_TIMEOUT`, `RESPONSE_TIMEOUT`, `RESET`, `BAD_RESPONSE`, `BLOCKWISE_FAILED`; a `RESPONSE_TIMEOUT` after
  responses that failed verification, which RFC 8613 §8.4 drops, has the last of them as cause and their count in
  its message), the session or
  connection (`SESSION_ENDED`, `CONNECTION_CLOSED`), message security (`SECURITY` when the request could not
  be protected and nothing was sent, `UNVERIFIED_RESPONSE`), the host lookup (`UNRESOLVED_HOST`, for
  whatever an `EndpointResolver` throws, its own timeout included, and for a host name given to the default one,
  which takes only IP literals and `localhost`), limits (`MESSAGE_TOO_LARGE`, `IDENTIFIERS_EXHAUSTED`), or the endpoint
  (`TRANSPORT_UNAVAILABLE`, also for every `coaps` URI until DTLS exists, and for a `coaps+tcp` or `coaps+ws` URI
  without a transport that runs TLS for it, `TRANSPORT_FAILED`, `CLOSED`).
  `IllegalArgumentException` and `IllegalStateException` are kept for mistakes of the caller, such as a
  malformed URI string, `CancellationException` for a cancelled caller, and error codes are returned as
  responses; a server's handler may throw one as `CoapResponseException`. A call after `close()` fails with `CLOSED` without resolving its host, and one racing `close()`
  too, a ping on a connection included: the closed state is checked under the lock that registers the
  exchange. A malformed link-format document from a server is `BAD_RESPONSE`, with the parser's message, and so
  is a response with a critical option that is unknown, repeated or of a length it cannot have, such as a 4-byte
  Block2; an elective one of a bad length is ignored (RFC 7252 §5.4.1, §5.4.3).
  `Reason` may gain constants in any minor release, so a `when` over it keeps an `else` branch.
  `CoapException` is a `KcoapException` (kcoap-common), the root of every protocol's exception in kcoap, so one
  `catch` covers it and the OSCORE and EDHOC failures alike.
- **Swift**: the requests, `ping` and `discover` of `CoapClient`, and `CoapEndpoint.ping`, list `KcoapException`
  and `CancellationException` in `@Throws`, so on Apple platforms Swift catches a `CoapException` as an `NSError`
  (`do { try await client.request(request: request) } catch { ... }`), with the Kotlin exception in its
  `userInfo` under `"KotlinException"`. The overloads that take a URI as a string list the `IllegalArgumentException`
  of `CoapUri.parse` too. Other mistakes of the caller are not listed and end the process, as a failed
  precondition does in Swift. The Swift smoke test of the macOS CI job
  ([kcoap-swift-smoke](../kcoap-swift-smoke/README.md)) checks both.
- **Configuration**: `CoapEndpointConfig` and `CoapClientConfig` are built with a DSL
  (`CoapClientConfig { requestTimeout = 5.seconds }`) or a `Builder`, which Swift uses too, and have a `Default`
  and `toBuilder()`; new options go into the builder, so neither source nor compiled callers break when one is
  added. They have no public constructor. Values are checked when the configuration is built
  (`CoapClientConfigTest`, `CoapEndpointConfigTest`). `security`, and `access` and `freshness` of a resource, can be
  set but not read, so a block that would assign one to itself does not compile (`WriteOnlyOptionsTest`).
- **Lifecycle**: one terminal transition however the endpoint ends (`close()`, cancellation of its
  scope, a failed datagram transport), with `closeCause` (`CLOSED` or `TRANSPORT_FAILED`) and
  `awaitClosed()`; a `ReopeningTransport` opens the next datagram transport instead. Open exchanges fail,
  `observe` collectors get a terminal failure, later calls fail at once. Receiving starts when a server attaches or the first request goes out. A send the transport
  refuses fails at once with `TRANSPORT_FAILED`. The server pipeline is one failure boundary: whatever
  throws, the client gets an answer (5.00 with Max-Age 0 unless the security layer says otherwise), a
  failing notification removes its observer, and nothing escapes to the application's exception
  handler. A callback whose own `withTimeout` expires has failed like any other; only a stopped server
  counts as cancellation. A request on a connection whose handler was cancelled, by `CoapServer.close()` for example,
  gets 5.03 (RFC 8323 §3.3). What fails while one message of a read, or one timer of a tick, is handled fails that one
  only; the connection and the endpoint go on. A transport whose failure is a `CancellationException` nobody asked
  for has failed as well: its connection closes, or its datagram endpoint does.
- **Resource bounds, RFC 7252 §11.3**: everything a peer can make the endpoint keep is bounded, in total
  and per peer, and what a bound refuses is reported as `EndpointEvent.LimitReached`.
  `CoapEndpointConfig.maxDeduplicationEntries` and `maxDeduplicationEntriesPerPeer` (50 000 and 10 000; the
  oldest entry §4.5 lets the endpoint process again makes room, else the new message is dropped silently,
  and three quarters at most hold entries that must be kept), `maxReservedMessageIds` and
  `maxReservedMessageIdsPerPeer` (262 144 and 65 536; a message needing a new Message ID is refused, §4.4,
  a response to a Non-confirmable request at three quarters, and a refused notification goes later),
  `maxConcurrentRequests` (256; piggybacked 5.03 with Max-Age), `maxExchangesPerPeer` and `maxExchanges`
  (256 and 16 384; `IDENTIFIERS_EXHAUSTED`, and in total first forgetting Non-confirmable messages kept for a
  Reset, then giving up Confirmable ones unacknowledged after a retransmission), `CoapServerConfig.maxObservers`,
  `maxObserversPerPeer` and `maxObserversPerResource` (10 000, 32 and 1 000; served without Observe,
  RFC 7641 §4.1), `ReliableTransportConfig.maxPendingConnections` (128; accepted connections awaiting
  their CSM) and `maxConnections` (900; accepted connections beyond it are closed). A connection runs at most
  `maxConcurrentRequestsPerConnection` handlers (half of all; 5.03 with Max-Age), queues 256 KiB before responses wait,
  owes at most 1 024 Pongs and keeps at most 2 048 refusals its peer has not read (else it is aborted), and is dropped
  when its peer takes no data for `writeStallTimeout` (a minute). Non-confirmable
  notifications to unauthenticated observers are interspersed with Confirmable ones (RFC 7641 §7).
- **Too Many Requests, RFC 8516**: `CoapResponse.tooManyRequests(retryAfter)` answers a client that asks
  too often with 4.29 and Max-Age; `CoapResponse.retryAfter` reads the wait of a 4.29 or 5.03, and the
  client's `RetryAfter` waits it out, up to a cap and cancellably, and asks again.
- **Threads**: every public type is safe to use from any number of coroutines on any dispatcher; the
  endpoint runs on the dispatcher of the scope it is given, so on Android or iOS give it one of the application's on
  `Dispatchers.Default`, not an Activity's `lifecycleScope`, which would close the endpoint with the screen. Under
  `runTest`, give it `testScheduler.timeSource`: timers wait on the dispatcher's clock and must read the same one (the
  endpoint warns when they disagree).

- **CoAP over reliable transports, RFC 8323** (`ReliableMessaging`, sans-IO, one per connection, and
  the connection management around it): CSM first from both sides, the peer's required first and
  within `csmTimeout`, Max-Message-Size and Block-Wise-Transfer cumulative (§3.3, §5.3);
  Max-Message-Size enforced both ways; Ping/Pong with the Ping's token and Custody (§5.4); Release on
  idle client connections and at shutdown, draining and Hold-Off when received (§5.5); Abort with
  Bad-CSM-Option for missing or invalid CSMs, format errors, oversize messages and unknown critical
  signaling options (§5.2, §5.6); keep-alive pings, and one to an accepted connection that was silent for
  `acceptedIdleTimeout` (10 minutes); requests both ways, 5.01 without a server (§3.3);
  connection loss fails exchanges and removes observers (§3.4, §7.4); BERT in both directions (§6);
  Observe without message types, values ignored on receipt, explicit deregistration (§7). Clients
  connect on demand through `Connector`s, one connection per peer; servers accept from
  `ConnectionListener`s. Settings in `ReliableTransportConfig`.

## Not yet

DTLS (`coaps`, last on the roadmap; the endpoint already follows the rules in `docs/architecture.md`),
a TLS listener and a `coaps+tcp` client off the JVM (docs/platforms.md; `coaps+ws` works on the ktor engine's TLS where it
authenticates the server), multicast and with it Q-Block's rules for it (RFC 9177 §4.8), of proxying a cache that
several clients share, HTTP (RFC 8075) and servers behind the proxy over other transports than UDP, client
re-registration when Max-Age expires (optional in RFC 7641 §3.3.1), a per-client rate limiter that answers 4.29 by
itself (RFC 8516 §3 leaves it to the application).

## Verified by

- RFC 8323 §3.2 Figure 5 and §5.7 Figures 11 and 12 byte for byte; `ReliableMessagingTest` and
  `SignalTest` per section without sockets or clocks; `ReliableTransportTest` end to end over
  `kcoap-testkit`'s in-memory connections on virtual time; `ReliableLoopbackTest` over real TCP and
  WebSocket sockets; libcoap in both directions over `coap+tcp` and `coap+ws` (`interop/README.md`).

- The RFC 7252, 7641, 7959, 6690, 9175 rules as unit tests named after their sections, on virtual time
  over `kcoap-testkit`'s simulated network, including loss, duplication and reordering. The tests that
  need no stack are in kcoap-coap-message: the codecs (RFC 8613 Appendix C messages byte for byte, the
  RFC 8323 framings, fuzzing), link format, the signaling-option registry, `CoapRequest` and
  `CoapResponse`.
- The message-security SPI with a fake OSCORE-like protection (inner options and code moved into the
  payload): protection per block and per notification, unprotected 4.01 / 4.00 errors with Max-Age 0,
  structured error bodies, challenges. Access policies against a scripted client (`AccessPolicyTest`:
  nothing buffered, registered or burst for a refused request, identity-keyed observations, filtered
  discovery), and forged unprotected errors to protected requests, CON and NON, Block1, Q-Block and
  Observe, none acted on (`UnverifiedResponseTest`).
- Outer Blocks (`OuterBlocksTest`, `OuterBlockResponseTest`): the bounds on size, number and time, blocks of two
  requests and of two senders, repeated, stray and forged blocks, notifications, and what the answers tell a stranger.
- Live interop with libcoap v4.3.5b in both directions (`src/jvmTest/.../interop`, see
  `interop/README.md`).
- The client's error contract (`ClientErrorContractTest`): an exchange opened while `close()` runs fails
  with `CLOSED` at once on virtual time, calls after close resolve nothing, `SECURITY` and
  `UNRESOLVED_HOST` carry their causes, cancellation is never translated, and a transfer whose blocks run out of
  numbers, at a size the server chose, is `BLOCKWISE_FAILED`. Responses that fail verification
  (`VerificationFailureTest`): each a `ResponseRejected`, and the `RESPONSE_TIMEOUT` that follows on virtual time has
  the last as cause, for a request, an observation and a Q-Block body. Responses no server should send
  (`ResponseOptionsTest`): every registered option with every bad length, in a response, a notification and a later
  block, and mutated responses to every kind of call, over UDP, with Q-Block and on a connection, from which only a
  response or a `CoapException` comes out.
- Observability: every reason of `MessageRejected` and `MalformedMessage` in the messaging tests
  (`UdpMessagingTest`, `ReliableMessagingTest`, `RequestResponseTest`), `RequestCompleted` per request with its
  bounded fields (`RequestCompletedTest`), `SecurityRejected` for a failed verification and a freshness challenge
  (`MessageSecurityTest`) and for a request that is not fresh (`RequestFreshnessTest`), the stats
  of an endpoint and a server as state comes and goes (`StatsTest`, `QBlockReliableTest`), listeners combined with `+` (`EndpointEventListenerTest`) and called outside the locks
  (`ReliableTransportTest`), and `CoapResponseException` for a request and a notification
  (`CoapResponseExceptionTest`). Rejected input logged once at DEBUG without a stack trace, and nothing at WARN:
  malformed datagrams, invalid ACKs and Resets, datagrams from UDP source port 0 (`PeerInputLoggingTest`), responses
  that failed verification (`VerificationFailureTest`) and requests message security rejected
  (`MessageSecurityTest`).
- A running client and server under hostile input (`EndpointFuzzTest`, [testing.md](../docs/testing.md#fuzzing-a-running-client-and-server)):
  requests, blocks and notifications lost, repeated, reordered, replayed, changed and sent from elsewhere, over UDP and
  connections; every answer is the client's own, no state outlives its lifetime, and the next client is served.
- Requests no client should send (`RequestOptionsTest`): every elective option with every bad length gets the
  ordinary answer with TRACE logging on, over UDP and a connection, and of thousands of mutated requests every
  Confirmable one gets an answer or a Reset and none makes the server log an error.
- Failing callbacks (`CallbackFailureTest`), a table of every kind, each with an exception and with its own expired
  `withTimeout`, over UDP and a connection: the caller gets an answer, one record or event says what happened, and the
  next request is served. A block of a Q-Block2 body that cannot be protected is asked for again, or ends its observation.
- Isolation of what one read or timer tick brings (`EffectIsolationTest`), with a peer's Abort behind the message that
  fails; transports that fail with a cancellation (`TransportCancellationTest`), on every path: read, write, receive,
  send, accept and close, and with a ktor selector closed under real sockets (`ClosedSelectorTest`, JVM).
- Lifecycle, cancellation, failure boundaries and every resource bound per test class
  (`EndpointLifecycleTest`, `CancellationCleanupTest`, `FailureBoundaryTest`, `ResourceBoundsTest`,
  `TimeSourceContractTest`, `AmplificationTest`, `AddressVerificationTest`), on virtual time; floods from
  thousands of spoofed sources against each bound, with a real client served throughout
  (`SpoofedFloodTest`); `ConcurrencyStressTest` on real threads through
  `kcoap-testkit`'s `Stress`, on the JVM and Kotlin/Native: close racing requests and collectors, the
  observer registry, the connection pool, requests racing an idle Release.
- The forward proxy between a client and a server on virtual time, over datagrams and connections: what it forwards and
  what it refuses (`ForwardProxyTest`, `ProxyTargetsTest`, `ProxyAddressCheckTest`), its limits (`ProxyLimitsTest`),
  blocks (`ProxyBlockwiseTest`), observations (`ProxyObserveTest`, `ProxyProtectedObserveTest`), Hop-Limit
  (`ProxyHopLimitTest`) and hostile input (`ProxyHostileInputTest`); in the endpoint fuzzer; over real sockets
  (`ProxyLoopbackTest`); and with libcoap's client and server on its two sides (`LibcoapClientThroughKcoapProxyTest`).
  The client's half is `ClientProxyTest`.
- Q-Block (RFC 9177): every figure of §10 and Appendices A–B as a script on virtual time
  (`QBlockFiguresTest`), the server, the client and both together at 10 % and 30 % loss (`QBlockTest`),
  Observe (`QBlockObserveTest`), Q-Block bodies on real threads (`QBlockStressTest`), and libcoap
  4.3.5b in both roles with its deviations pinned, plus a soak of 20 runs every night
  ([docs/testing.md](../docs/testing.md#nightly-soak)).
- Line coverage 98% (`./gradlew :kcoap-coap:koverXmlReport`).
