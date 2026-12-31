# 0027. OSCORE without stored state, and signaling without OSCORE

Date: 2026-12-31. Status: accepted. Checklist rows oscore-6 and oscore-8.

## Context

A pre-shared OSCORE key needs a store that keeps the sequence numbers across restarts, or a restarted device repeats
nonces (ADR 0013). Not every application has a store it can trust, and a browser has none. RFC 8613 Appendix B.2
describes another way: the two sides put random strings into the ID Context and derive new keys after a restart. It
calls that an example of a protocol, which a server "needs to be configured to run".

RFC 8613 §4.3 lets the signaling messages of CoAP over TCP and WebSockets be protected, too.

## Decision: Appendix B.2

- **Off unless it is used.** `ServerRederivation` and `ClientRederivation` are what an application gives to
  `OscoreServer` and `OscoreClient` in place of contexts. Nothing changes for contexts with a store or from EDHOC, and a
  server without `ServerRederivation` answers an unknown context with 4.01 as before.
- **The server knows its clients.** It is given the parameters of each, with `add` and `remove`, and keeps one context
  and one key K_HMAC for each. So whatever arrives, its state is bounded by what the application added. Nothing is
  evicted, and the 5.03 of Appendix B.2.1 is not needed. Clients that are looked up in a database are not supported.
- **R2 with an HMAC** (Appendix B.2.1): S2 and a tag of 8 bytes each, made with one K_HMAC for all runs of a client. It
  is erased with the first request #2 that verifies, and counts for 93 seconds (MAX_TRANSMIT_WAIT) at most. A copy of
  request #1 costs the server two derivations and an encryption and leaves nothing else behind.
- **Only a verified request changes anything.** The client's context is replaced by a request #2 with an R2 of this
  server. Several of them may arrive at once, so after a request verified, the server looks under its lock whether the
  client has that context by now. If so, the request goes through its replay window.
- **No resource sees request #1.** It may be a recorded one, whatever its method. It is answered through
  `UnprotectedRequest.challenge`, like the Echo challenge of Appendix B.1.2. The server's deduplication forgets such
  requests first, so that copies of one do not fill it.
- **The client's stack sends the request again**, by the way it has for an Echo option: `OscoreClient` puts one into the
  verified 4.01. The value goes to nobody, since the stack returns it only in the context it came in.
- **But not every request.** A 4.01 with an R2 says that the server does not know the context now. An earlier run of the
  server may have processed the request: somebody on the path can hold the response back until a restart and then send
  the server a copy. In a context of R1 alone that cannot be, so any request goes again. In one of R2 and R3 a GET,
  FETCH, PUT, DELETE and iPATCH do, and a POST or PATCH ends with `UNVERIFIED_RESPONSE`, as ADR 0008 has it for a server
  that lost a context of EDHOC.
- **The client gives a context up only for a verified 4.01.** Anybody can send an unprotected one. For a server that
  does nothing else, the application calls `renew()`.
- **What cannot be request #1 is refused**: a request that wants no response, and a Q-Block body, whose messages do not
  wait for each other. The body waits for a request under way, for 93 seconds at most.
- **IDs on the wire** as the RFC has them: 'kid context' is a CBOR byte string until a response verified, and the ID
  itself from then on. An R2 of kcoap's server never begins like a CBOR byte string, so the two cannot be confused. The
  client takes an R2 of 1 to 32 bytes.

## Decision: signaling stays unprotected

§4.3 is a MAY. Signaling goes from hop to hop, while OSCORE protects from end to end, so on a connection through a proxy
it could protect nothing. A context of its own for each connection, in both roles on both sides, would have to reach
into the part of the stack that sends Pings and Releases, below message security, and there would have to be a rule for
peers that do not protect theirs. Whoever is on the path could still end the connection. TLS protects signaling where
that matters.

## Alternatives considered

- **B.2 by default, in place of a store.** It costs a round trip after each restart and needs good random numbers. RFC
  8613 leaves it to configuration.
- **A cache of the R2 that were sent**: state that a flood of recorded requests fills.
- **EDHOC only.** It has forward secrecy and authenticates each side with its own key, but it needs credentials and more
  code. The [getting-started guide](../getting-started.md#oscore-with-pre-shared-keys) says when to take which.

## Consequences

- The first request after a restart of either side costs one round trip more, and every request carries 25 bytes of ID
  Context.
- One process for each Sender ID: two that use the same one take the context from each other with every request.
- There is no forward secrecy, and no proof that a request is recent: request #2 is at most 93 seconds old, and a later
  one may have been held back for as long as its context lives. `RequestFreshness` (ADR 0021) is for that.
- An observation ends with its context, without a message, as it does when a server restarts.
- A forged request with a known 'kid' costs the server one derivation instead of a lookup. `maxConcurrentRequests`
  limits how many run at once.
- A server that restarts during a Q-Block upload ends it. An upload in Block1 begins again.
- The parameters, and with them the Master Secret, stay in memory, since every run needs them.
- `RederivationInteropTest` runs this against libcoap 4.3.5b in both roles.
