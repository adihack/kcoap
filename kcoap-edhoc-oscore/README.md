# kcoap-edhoc-oscore

EDHOC as the key establishment for OSCORE, over CoAP:

| Spec | What | Where |
|---|---|---|
| RFC 9528 App. A.1 | OSCORE context from an EDHOC session: exporter-derived Master Secret and Salt, application AEAD and HKDF, Sender/Recipient IDs from C_R/C_I (Table 14) | `EdhocSession.oscoreParameters()`, `oscoreContext()` |
| RFC 9528 App. A.2 | EDHOC over CoAP, forward flow: POST to `/.well-known/edhoc`, `true`/C_R prefixes, Content-Formats 64/65, error responses (A.2.3), in the application model of kcoap-coap-message (`CoapRequest`, `CoapResponse`) | `EdhocOverCoap`, `EdhocServer.handle()`, `EdhocResource`, `EdhocClientHandshake.run()` |
| RFC 9668 §3 | EDHOC + OSCORE combined request: message_3 on the first OSCORE request, the EDHOC option, one at a time, the sequential flow when it does not fit, server processing order and errors | `CombinedRequestSecurity`, `CombinedRequestServer`, `EdhocClientHandshake.runCombined()` |
| RFC 9668 §4 | Connection identifiers usable as OSCORE IDs: C_R and C_I unique among the sessions and Recipient IDs of their side, C_R never C_I, also under concurrent handshakes | `EdhocServer`, `ClientContexts` |
| RFC 9528 §9.7, App. A.2 | Pending server sessions bound to the peer that sent message_1, bounded in total and per peer, the oldest evicted past a grace period, expired after MAX_TRANSMIT_WAIT, secrets wiped; a verified address (Echo) before message_2 when the server is busy | `EdhocServer`, `EdhocServerEvent` |

## Server

```kotlin
val contexts = InMemoryContextRepository()                     // shared by EDHOC and OSCORE
val edhoc = EdhocServer(responderConfig, crypto, contexts, eventListener = { metrics.count(it) })
val security = CombinedRequestServer(edhoc, OscoreServer(contexts))
CoapServer(transport, scope, CoapServerConfig(security = security)) {
    resource(".well-known") { add(EdhocResource(edhoc)) }  // calls edhoc.handle(payload, peer, echo)
    resource("lights") {
        // Only OSCORE reaches it (the default with message security); the policy narrows it to operators.
        access = AccessPolicy { request ->
            val client = request.securityIdentity as? EdhocIdentity
            client != null && client.peerCredential in operators
        }
        get { CoapResponse.content("on") }
    }
}
```

`EdhocServer` puts the context of every completed session into any `MutableSecurityContextRepository`
(kcoap-oscore), usually the one its `OscoreServer` finds contexts in. There is one per handshake, and a client may run as
many as it likes, so a repository needs a bound. `InMemoryContextRepository` has one, 20 000 by default, and evicts the
context that was not used lately, but never one with a live observation; when every context has one, the next handshake
fails with an EDHOC error. An evicted client gets OSCORE's unprotected 4.01 "Security context not found", or 4.00 "Decryption failed" once its old C_R went to
another client, and takes either as the signal to run EDHOC again. A session is established all or nothing:
when the repository, the sequence number store or the `EdhocSessionListener` throws, or the handler is
cancelled, the context is removed again, the session wiped, and the client gets "EDHOC failed" in a 5.00
(RFC 9528 Appendix A.2.3). It gets the same when a credential resolver or an EAD handler bounds its own time with
`withTimeout` and that expires. `CombinedRequestServer`
decorates any `ServerMessageSecurity` that verifies against those contexts, such as `OscoreServer` or a
decorator of it.

`EdhocServer.handle` answers everything a peer sends with a response, never an exception: a malformed
payload (`EdhocOverCoap.parseRequest` throws `EdhocException`) and every failed EDHOC step become the
EDHOC error response of RFC 9528 Appendix A.2.3. A malformed payload includes a connection identifier in any
encoding but the one RFC 9528 §3.3.2 gives it, such as `18 05` or `41 05` for `05`.

`EdhocResource` is `AccessPolicy.Public` of its own, so clients run EDHOC before they have OSCORE; every
other resource of a server with message security refuses requests without it (ADR 0008). A request
verified with a context this server established carries an `EdhocIdentity` (`EdhocSession.oscoreContext`
attaches it): the peer credential EDHOC authenticated, its identifier, and the context's `OscoreIdentity`.
Authorize on the credential; the Recipient ID is a C_R the server may give a later session.

Until message_3 verifies, nothing about a client is authenticated, so the server bounds what clients can
make it keep (RFC 9528 §9.7):

- **C_R** is reserved in the same locked step that checks it is free, before message_2 is composed, and
  stays reserved until the session's OSCORE context is in the repository: concurrent handshakes of one
  server never share one, nor collide with a context it is adding (RFC 9668 §4.1.2). The context is added
  only if its Recipient ID is still free (`MutableSecurityContextRepository.addIfAbsent`), so when another writer
  of the repository took it meanwhile (a second `EdhocServer` for another application profile, RFC 9668
  §5, or the application), the handshake fails with "Connection identifier in use" and that writer's
  context stays. It is one random byte while there are free ones. A `ConnectionIdentifierProvider` of your own in
  `EdhocResponderConfig.connectionIdentifiers` is asked up to 16 times for one that is free.
- **Peer binding.** A session continues only for the peer that sent message_1 (for DTLS, the same
  session in any epoch). A message_3, an error message or a combined request from any other peer gets
  the answer for an unknown C_R, costs no cryptography and leaves the session waiting
  (`EdhocServerEvent.ContinuationFromAnotherPeer`). Only this pending state is bound to the address; a
  client whose address changes between message_1 and message_3 starts again. OSCORE contexts are not
  bound to addresses.
- **Bounds.** At most `maxPendingSessions` (64) sessions are in progress, at most
  `maxPendingSessionsPerPeer` (8) for one peer, where a peer is an address and port (for DTLS, a
  session). A message_1 beyond the per-peer bound is refused before any processing with an EDHOC error
  in a 5.00 response (`EdhocServerEvent.LimitReached`).
- **Eviction.** When all places are taken, the session that has waited longest for message_3 makes room
  for the new one if it has waited longer than `pendingSessionGracePeriod` (10 s); it is wiped and
  reported (`EdhocServerEvent.SessionEvicted`). Only when every waiting session is within its grace
  period is the new message_1 refused as above. A client that answers message_2 within the grace period
  is never evicted. A grace period of at least `pendingSessionLifetime` turns eviction off.
- **Size.** A request body of more than `maxRequestBodySize` bytes (32 KiB, room for a chain of post-quantum
  certificates) is refused unread with 4.13 and the limit in Size1, and a session it names keeps waiting. The
  CoAP server has assembled it by then, up to its own `CoapServerConfig.maxRequestBodySize`. Where
  credentials go by `kid` or `x5t`, without post-quantum algorithms and large EAD items, 1 KiB is enough.
- **Expiry.** A session without message_3 after `pendingSessionLifetime` (MAX_TRANSMIT_WAIT, 93 s) is
  dropped on the injected `timeSource`, its ephemeral key and PRK_3e2m wiped
  (`EdhocServerEvent.SessionExpired`). A client's error message, and a handler cancelled mid-handshake,
  wipe them too and give the place back. Where the transport notices that a peer is gone,
  `EdhocServer.forgetPendingSessions(peer)` does it at once.

- **Address check.** Once `addressVerificationThreshold` sessions are in progress (half of `maxPendingSessions`), a
  message_1 over UDP gets a 4.01 with an Echo option instead of message_2 (RFC 9528 Appendix A.2, RFC 9175 §2.4),
  before any EDHOC processing and without taking a place. A client that receives at its address sends message_1
  again with the value, as kcoap's does by itself, and pays one round trip more. The value is a time and a MAC over
  it and the address, so the server keeps nothing for clients that never answer. Over TCP, WebSocket and DTLS,
  whose handshakes have shown the address, nobody is asked.

So a flood of message_1 from spoofed addresses costs the cryptography of 32 handshakes per 93 s with the defaults, and
an HMAC per message beyond that; the other 32 places stay free for clients that answer. A threshold of 0 asks every
client from the start, which locks out clients that do not support Echo; one above `maxPendingSessions` never asks.
Behind a gateway all clients share its address: raise `maxPendingSessionsPerPeer` for it, and choose C_R of 6 random
bytes, or anybody there ends the handshakes of the others by trying all 48
([operating](../docs/operating.md#a-coap-proxy-for-devices)); the Echo passes through a proxy. `EdhocResource` hands
the request's Echo option to `EdhocServer.handle(payload, peer, echo)`; a resource of your own does the same, or its
clients cannot get in while the server is busy. A message_1 sent block-wise, which a large EAD_1 or a small block size
needs, is asked for once the server has all of it; kcoap's client then sends all its blocks again with the value. A
client that repeats only the last one gets a 4.08.

Both `EdhocServer` and `EdhocClientHandshake` take a `sequenceStore` for the contexts they derive. By
default each context gets its own `EphemeralSequenceNumberStore`, which fits keys that are new with every
session. Pass a durable store to resume a context after a restart (`oscoreParameters` explains how). The
store keys its limits by context name, the Sender and Recipient ID pair, which is unique only among the
contexts of one repository: a client gives each server it talks to its own durable store (or one that puts a
name of the server in front of the context names, used again for the restore), and a server does not
share its store with contexts outside its repository. Of two contexts with one name in one store, one fails.

A client that runs EDHOC again keeps its old context too, until that is evicted, and the observations it made with it,
until their collectors stop. A new collector observes under the new context. kcoap does not replace the old one by
itself, since several devices may share a credential. Where each device has its own,
`EdhocServer(..., listener = OneContextPerCredential(contexts))` keeps one context per credential, also when a key update
replaced the first one, and the observations of the old one end with it ([ADR 0019](../docs/adr/0019-revocation.md)).

**A context outlives the credential it came from**: EDHOC looks at the `exp` of a token, or at the validity of a
certificate, during the handshake only. `ExpiringContexts(InMemoryContextRepository())`, given to `EdhocServer` and
`OscoreServer`, ends a context with the credential of its peer. The [guide](../docs/guide-client-server.md#clients-with-a-token)
has a server for clients with tokens (CWT). There `OneContextPerCredential` needs a `clientOf` as well, since a renewed
token is another credential.

`CoapServer.recheckObservations()` ends those observations at once instead of at the next change. How to withdraw a right,
or a context, and tell the client is in the [guide](../docs/guide-client-server.md#revoking-a-client).

## Client

```kotlin
val peers = PeerSecurity()
val client = CoapClient(transport, scope, CoapClientConfig { security = peers })
val server = CoapUri.parse("coap://192.0.2.1")
// Two round trips in total (RFC 9668): message_1 and message_2 here, message_3 with the first request.
val (_, protection) = EdhocClientHandshake.over(client, server, initiatorConfig, crypto).runCombined()
peers.install(client, server, protection)
client.get("coap://192.0.2.1/lights")
```

The server has no context before it processed message_3, so the protection keeps message_3 until a response
verifies (`CombinedRequestSecurity.isMessage3Pending()` tells):

- **One request at a time.** While the first request waits for its answer, the others wait too (RFC 9668
  §3.2.1), in `protectRequest`. That does not count towards their own `requestTimeout`, which starts when the first
  one was answered or has failed, so such a call may take longer than the timeout. Make the first request a
  short one: an observation or a slow resource holds the others until its first response.
- **A request that does not fit** one message of the link together with message_3 (a 1024-byte Block1 with an
  `x5t` credential, any request of a post-quantum suite) is sent after message_3, which goes alone to the EDHOC
  resource, as in `run()` (§3.2.2 step 3.1). That costs the round trip the combined request would have saved, or one for
  each block of a message_3 that goes block-wise; the `requestTimeout` holds for each block, not for all. The same
  goes for a Non-confirmable request, whose loss would go unnoticed until the server has dropped the session.
- **A Q-Block body** (RFC 9177, off by default) goes after message_3 too, for one round trip more when it is the first
  request: its blocks do not wait for each other, so the later ones could reach a server without a context, and a
  Non-confirmable body holds the peer's one NSTART slot, which message_3 needs. Before the body takes that slot,
  `prepareBody` sends message_3 alone or waits for the request under way with it. A Confirmable request of one message
  still carries message_3, and so does the probe of `QBlockMode.PROBE`.
- **A body under way when the protection of a new handshake is installed**, with Q-Block or without, ends in the context
  it began in. When the server no longer has that one, as with `OneContextPerCredential`, the client begins the body
  again in the new one, once, where nothing can take effect twice by that: always for GET, FETCH, PUT and iPATCH, for
  POST and PATCH until the last block was sent. Otherwise, and with Q-Block, the call fails with `UNVERIFIED_RESPONSE`.
- **A first request that got no verified response** (lost, timed out, cancelled) leaves open whether the server has
  message_3. The next request sends it alone first. When the server answers that there is no session for it (EDHOC
  error code 1), the client drops message_3 and goes on in plain OSCORE. The application's own request is never
  repeated for this, because the server may have acted on it.

A proxy may cut the combined request into blocks: the server puts it together before it looks for message_3 (§3.3.2
step 0, [ADR 0022](../docs/adr/0022-outer-blocks.md)). `CoapEndpointConfig.maxUnfragmentedSize` of the client bounds
what message_3 and the request may have together (§3.2.2 step 3.1).

When message_3 on its own gets no answer, or an EDHOC error, the request that sent it and those that waited for it
fail with `CoapException.Reason.SECURITY`, whose cause says what happened: a `CoapException` with its own reason, such
as `TRANSMISSION_TIMEOUT` (`RESPONSE_TIMEOUT` under a `requestTimeout` of less than 93 s), after which the next request
tries again, or an `EdhocPeerErrorException`. A bound of the client's own endpoint (`IDENTIFIERS_EXHAUSTED`) fails only
the request that met it. The requests that wait never use up the places of `maxExchangesPerPeer` and `maxExchanges` for
message_3: it has one of its own.

A `ClientMessageSecurity` around `CombinedRequestSecurity` passes `protectRequest(request, peer, maxMessageSize)`,
`prepareBody(request, peer, mayWait)` and `ProtectedRequest.onExchangeEnded()` on, which Kotlin's `by` does. Without
`prepareBody`, a Q-Block body as the first request is refused; without `onExchangeEnded`, a failed first request holds
the others for up to 93 s. `ProtectedRequest.protectInSameContext` ends a body or an observation that began under an
earlier session.
It passes both `cacheScope` members on as well; without them nothing is cached, and a new collector joins an observation
made under an earlier session. Every session has a scope of its own, so what the client kept or observes under one is
not served under the next.

**One C_I per session.** The server's kid towards this client is C_I, so the client must not give the same one to two
servers (RFC 9668 §4.1.1). `PeerSecurity.contexts`, a `ClientContexts`, holds the contexts of the installed protections
and the C_I of the handshakes in progress, and the handshakes of `EdhocClientHandshake.over` ask it before they choose.
Random identifiers get longer than one byte when all 48 of those are taken; a `ConnectionIdentifierProvider` of your own
is asked again up to 16 times, and when it has nothing else the run fails before anything is sent. A client without
`PeerSecurity`, or with one wrapped in a `ClientMessageSecurity` of its own, makes a `ClientContexts`, passes it to every
handshake as `contexts`, and removes the contexts it no longer uses from its `repository`.

**New keys without a handshake.** `EdhocSession.keyUpdate(context)` (RFC 9528 Appendix H) replaces the keys of a session
that both sides kept, and `oscoreContext` derives the next OSCORE context from them, with the same identifiers. Both need
the same `context`, which kcoap leaves to the application: here the client chooses it and sends it under the old keys.
Handlers run at the same time, so the server takes one update of a session after the other, with a `Mutex` per session.
Make the `EdhocServer` and the handshake with `keepsSessionKeys = true` for this, or the sessions have no keys to update.

```kotlin
// Server: the handler of a resource "rekey", with the session its EdhocSessionListener kept for this client.
val fresh = updating.withLock {
    session.keyUpdate(payload)
    session.oscoreContext(crypto)
}
contexts.remove(old)
contexts.addIfAbsent(fresh)
CoapResponse.changed() // goes out under the old context, as the request came

// Client, after the 2.04:
session.edhoc.keyUpdate(context)
security.install(client, server, OscoreClient(session.edhoc.oscoreContext(crypto)))
```

When the answer is lost, the client cannot tell which keys the server has, and runs EDHOC again. That is also what gives
the stronger guarantee: whoever has a session's PRK_out has all keys that later updates make from it.

`EdhocClientHandshake` takes a `suspend (CoapRequest) -> CoapResponse` function, the shape of
`CoapClient.request`, which `over` passes; any other carrier, or a test double such as
`{ edhocServer.handle(it.payload, peer, it.options.echo) }`, fits as well. `runCombined()` returns a `CombinedHandshake`,
which destructures into the session and the protection. A handshake fails with an `EdhocException`:
`EdhocPeerErrorException` when the server sent an EDHOC error, `EdhocTransferException` (with the
`response`) when it answered with something that is not EDHOC; `CoapException`s of the transfer pass through.
`isTransient` tells a server that is busy or failed itself, and a proxy that did not reach it, from a refusal: the same
handshake may succeed later.
When the OSCORE context cannot be derived at the end because the `sequenceStore` or the crypto backend threw, the
run fails with an `EdhocException` (error code 1), as `EdhocServer` does on its side: its cause is the
`OscoreException` of `SecurityContext.derive`, whose own cause is that failure. It also fails so when a `withTimeout`
of the credential resolver expires, while the caller's own cancellation passes.
When this side fails after message_2 arrived (message_2 or message_4 does not verify, a C_R equal to C_I), the server
gets the EDHOC error message (RFC 9528 §5.3.3, §5.5.3) and frees the session at once; the run waits at most 5 s for
that and fails with its own exception in any case.
`PeerSecurity.install(client, uri, protection)` reports a host that the client's resolver cannot resolve as
the client's requests do, a `CoapException` with `UNRESOLVED_HOST` and the failure as cause.
Both kinds are `KcoapException`s (kcoap-common), which `run`, `runCombined`, `EdhocServer.completeCombined`,
`PeerSecurity.install(client, uri, protection)` and `EdhocSession.oscoreContext` list with `CancellationException`
in `@Throws`, so Swift catches them as an `NSError`. A run that fails or is cancelled at any step
wipes what it holds (RFC 9528 §9.8): the ephemeral key X while it waits for message_2, PRK_4e3m and the
session's PRK_out and PRK_exporter after message_3.

After a success all of them are wiped too: on the client before `run` or `runCombined` returns, on the server once the
`EdhocSessionListener` has returned, which may take keys from the session's exporter until then. The OSCORE context has its
own keys and keeps working, also while message_3 is still pending, and the session's credentials, identifiers and cipher
suite stay readable. With `keepsSessionKeys = true`, on `EdhocClientHandshake` and on `EdhocServer`, PRK_out and
PRK_exporter stay in the `EdhocSession`; whoever got it calls `destroy()` once no more keys are to come from it.

`PeerSecurity` holds one protection per server, keyed by the transport endpoint the client's requests go to;
`install(client, uri, protection)` finds that endpoint with the client's own resolver. After a new handshake, `install`
replaces the old protection and drops its context, whose C_I is free again. Behind a proxy (`CoapClientConfig.proxy`)
all servers have the proxy's endpoint, so there it keeps one per server, by the host and port that the request names;
`remove(client, uri)` and `isProtected(client, uri)` go with it. A request to a server without a protection fails with
`CoapException.Reason.SECURITY` (its cause the `MessageSecurityException` of `PeerSecurity`) instead of going out in
plaintext, except for `unprotectedPaths` (the EDHOC resource); `PeerSecurity(allowUnprotected = true)` sends it in plain
CoAP on purpose, but never the rest of a call that began protected, nor a request for a server behind a proxy when only
the proxy's own address has a protection: that one was installed without `CoapClientConfig.proxy`, by mistake. Discovery
before the handshake (`client.discover(server)` for `rt=core.edhoc`) asks `/.well-known/core`, so it takes a plain
client or `PeerSecurity(unprotectedPaths = setOf("/.well-known/edhoc", "/.well-known/core"))`, and an EDHOC resource at
another path needs that path in `unprotectedPaths`, unless `allowUnprotected` is set. A client with Q-Block on runs
EDHOC as it is: the messages of the handshake go with Block1 and Block2 in either `QBlockMode`, without a probe, and the
first request after `install` probes when the mode is `PROBE`.

## Verified by

- RFC 9668 Figure 4, byte for byte.
- Complete handshakes over the CoAP framing, sequential and combined, with and without message_4,
  cipher suite negotiation across the transfer and its limit, and every error path of RFC 9668 §3.3.1 and
  RFC 9528 Appendix A.2.3: each malformed request payload as an `EdhocException` with a generic diagnostic on
  the wire and only the type of the offending CBOR item in its message, logged with the payload as a length,
  responses that are not EDHOC as `EdhocTransferException` (`EdhocOscoreTest`). A client run that fails while
  waiting for message_2 (the exchange throws, a 4.04, cancellation) or after message_3 (rejected, a sequence
  number store failing) aborts its Initiator, wipes X and destroys its session
  (`EdhocOscoreTest.aFailedHandshakeWipesTheInitiatorAndItsSession`); one that succeeds wipes the keys of the session
  too, unless it was told to keep them (`aCompletedHandshakeWipesTheSessionsKeysUnlessToldToKeepThem`).
- The sequential flow through a real client and server in virtual time, over datagrams and connections
  (`EdhocOverLinksTest`): with and without message_4, at the path discovery found, with messages that go block-wise,
  over a network that loses, repeats and delays messages, a message_3 sent twice, and the errors of each side as the
  other gets them.
- A resolver's or repository's own timeout, on either side, is a failure that is answered and raised; the caller's
  cancellation stays one (`ForeignCancellationTest`).
- The combined request through a proxy that cuts it into blocks, and both sides of MAX_UNFRAGMENTED_SIZE
  (`CombinedOuterBlockTest`).
- Both flows through kcoap's forward proxy, from a client on a WebSocket to a server on datagrams, and with datagrams
  that get lost on both sides (`EdhocThroughProxyTest`), and one client with protections for several servers behind a
  proxy (`PeerSecurityProxyTest`).
- The combined request completes whatever happens to it (`CombinedFlowTest`), through a real client and server in
  virtual time: a 3000-byte PUT as the first request with `x5t` credentials, a message_3 larger than a datagram over
  a network that loses and repeats messages (with ML-DSA-44 in `PostQuantumCombinedFlowTest`), a first request that
  is cancelled or lost, a Non-confirmable one, concurrent first requests, a message_3 the server rejects, Q-Block
  bodies and probes, a client that protects the EDHOC resource's path as well; the size limit to the byte in
  each framing; and on the server a repeated combined request, processed as plain OSCORE. With a `requestTimeout` of 5 s,
  a message_3 of three blocks over a slow link (with ML-DSA-44 too), requests beside a first one that takes too long, a
  silent server, and a sequence number store that hangs. With as many requests as the endpoint allows, down to one,
  message_3 still goes out.
- Q-Block bodies as the first request (`QBlockAfterEdhocTest`), through a real client and server in virtual time:
  Non-confirmable and Confirmable, uploads and downloads, over datagrams and a connection, beside other requests, with
  a message_3 that is slow or lost, a cancelled body, a second handshake during the wait, and over a network that loses
  30 % of the messages, never two in a row in one direction.
- The address check (`AddressCheckTest`): of 1000 message_1 from spoofed addresses 32 cost a key generation, and an
  honest client then completes through CoAP with one round trip more; an Echo value that is altered, expired, of
  another server or sent to another address is refused; nothing is asked over connections and DTLS; the check works
  together with the CoAP server's own (`AmplificationPolicy.ALL_RESPONSES`).
- C_I (`ClientContextsTest`): not that of another context, with or without an ID Context, nor of a session in progress;
  one at a time through the cipher suite negotiation; free again after a run that failed, was cancelled or whose context
  was replaced; longer ones when the short ones are used up; and a repository that fails or that somebody else writes to.
- New keys (`RenewedContextTest`): a second handshake replaces the context of the first on both sides, its observation
  ends, and the old keys are refused; the same after EDHOC_KeyUpdate; other credentials keep their contexts.
- Errors from the client (`InitiatorErrorsTest`): 20 attempts with a wrong trust anchor leave no session on the
  server; message_4 that does not decrypt, a C_R equal to C_I and a context that cannot be derived are reported; a
  report that fails or hangs changes nothing; nothing is sent in reply to an error or after cancellation.
- The glue on its SPIs: `EdhocServer` on any `MutableSecurityContextRepository` (it checks C_R with `find`
  and adds with `addIfAbsent`), `CombinedRequestServer` around any `ServerMessageSecurity` (and a 4.00 when
  that layer does not take the rebuilt request), a handshake to a resource at another path, the crypto
  backend asked once per configuration by both sides, not per session; through the stack,
  `PeerSecurity.install(client, uri, protection)` resolving the endpoint the client's requests go to, also with
  a resolver of the client's own for a name (`FullStackTest`).
- Handshakes over a network that loses, replays and changes messages, while an attacker POSTs message_1, true and changed
  (`EdhocEndpointFuzzTest`, [testing.md](../docs/testing.md#fuzzing-a-running-client-and-server)).
- OSCORE contexts derived on both sides interoperate. The OSCORE values themselves come from the
  EDHOC exporter, checked against RFC 9529 in `kcoap-edhoc`.
- Pending sessions (`EdhocServerSessionsTest`): C_R collisions with a session composing message_2 and
  with one completing, made deterministic with gates, and concurrent handshakes on real threads
  (`Stress.race`) that all draw the same C_R candidate; both fail without the reservation. Continuations
  from another peer (message_3, error message, combined request, another DTLS session) leave the session
  alone and run no cryptography; the bounds refuse before any cryptography, and a full server evicts the
  oldest session past its grace period; sessions expire on a `TestTimeSource`; a handler cancelled while
  message_2 is composed or message_3 processed gives back its C_R and place; dropped sessions have their
  ephemeral keys wiped; a second server on the same repository never replaces a context. Establishing is all
  or nothing: a repository that throws (before or after adding), a handler cancelled while it adds, a listener
  or a sequence number store that throws, each leave no context behind, no pending session and an unrun
  listener, and get "EDHOC failed" in a 5.00, also through `CombinedRequestServer`; a repository that cannot
  remove the context either still gets that answer, and an `Error` passes through after the same cleanup.
- Contexts that end: removing the context of a handshake ends the observation made with it, and a repository in which every
  context has an observation refuses the next handshake (`EdhocOverLinksTest`). Garbage, message_1 and message_3 with a byte
  changed and somebody else's message_3 are logged at DEBUG (`EdhocOscoreTest.whatAnAttackerSendsIsLoggedAtDebug`).

- Live against two independent implementations, as client and as server ([interop](../interop/README.md)): aiocoap with
  lakers (method 3, suite 2) and Eclipse Californium (methods 0 to 3, suites 0 to 3), with EDHOC over
  `/.well-known/edhoc`, the EDHOC + OSCORE request and OSCORE under the derived context (`AiocoapEdhocInteropTest`,
  `CaliforniumEdhocInteropTest`). `ImpairedPathInteropTest` repeats it with aiocoap over a path that loses, duplicates and
  reorders datagrams.

Not yet: the reverse message flow (A.2.2).
