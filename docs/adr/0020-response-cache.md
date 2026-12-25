# 0020. The client's response cache is private, above message security, and keyed by security context

Date: 2026-12-24. Status: accepted. Settled by V2-L of [plan-0.2.0.md](../plan-0.2.0.md) (coap-core-6).

## Context

RFC 7252 §5.6 lets an endpoint keep responses and answer equal requests from them. A client that polls a sensor over a
radio link saves the most by it, and kcoap had only the option values (Max-Age, ETag). A cache in a stack with
block-wise transfer, Observe and OSCORE has to settle where it sits, whose responses it hands to whom, and what makes a
response it keeps doubtful. Mistakes there do not fail: they serve an old state, or one context's data to another.

## Decision

- **In the client, off by default** (`CoapClientConfig.responseCache`). A response from a cache may be as old as its
  Max-Age, and whether that will do is for the application to say, also for a single request (`CoapRequest.bypassesCache`).
  Each `CoapClient` has its own, in memory. It is a private cache, not one that several users share, so nothing
  in it was fetched by anyone else.
- **Above block-wise transfer and message security.** It keeps whole bodies, only what message security verified, and
  with the Max-Age the server gave end to end (RFC 8613 §4.1.3.1). Below OSCORE it could keep nothing: every protected
  request is new on the wire.
- **The key** is the method, the peer, every option that is not NoCacheKey, the body of a FETCH, and a **security scope**:
  `CacheScope`, an object the security layer makes one of per security context and that is equal only to itself. Not
  `SecurityIdentity`: on a client it names the server, so an administrator's and a guest's context with one server have
  equal ones, and a cached response needs the access control a new one would get (RFC 7252 §11.2). A context established
  anew, by EDHOC for instance, is a new scope.
- **What went out counts, not what was looked up.** Message security picks the context per message, and one request may
  take many. A response is kept, and a 2.03 believed, only when every exchange of the call had the scope the lookup was
  for. A layer that names no scope, the default for implementations of the SPI, gets no cache.
- **Only 2.05 responses to GET and FETCH.** RFC 7252 makes error responses cacheable too; with the default Max-Age of 60
  seconds a 4.04 or 5.03 would outlive its cause, for a saving nobody asked for.
- **A request with any other method marks what is kept of its path**, for all contexts and queries, before it goes out
  and again when it is over, however it ended; so does the Location of its response. A response that was under way
  meanwhile is not kept, since nobody can tell which state it is from.
- **A notification marks, it does not fill.** RFC 7641 §3.3.1 lets a client answer from a notification, but one may have
  waited in the client before it was handled, so its age is not known well enough to call it fresh. What it does say is
  that the kept response is old: it is validated from then on, before the collector hears of the notification, so a GET
  made on one never gets an older state.
- **Two equal requests at the same time both go out.** Sharing one would share its cancellation, its timeout and its
  message type.

## Consequences

- An application that decorates `ClientMessageSecurity` passes `cacheScope` on, in both `ClientMessageSecurity` and
  `ProtectedRequest`; one that does not has no cache under message security. A layer of its own returns one `CacheScope`
  per security context, and never the same one for two.
- The plaintext of protected responses stays in memory until it is evicted or the client goes, also after its context
  is replaced. `CoapClient.clearCache()` drops it.
- With message security, `ClientContextResolver` is asked once more for each GET and FETCH.
- Observations use the scope too, with or without a cache: collectors of one resource share a registration (RFC 7641
  §3.1) only within a scope. One that joined the registration of an earlier context got what that context may see, or
  nothing more when the server had dropped it. Where a layer names no scope they are shared as before, since RFC 7641
  forbids a client to register twice for one resource and nobody can say that these are two.
- A change the server makes by itself is not noticed before Max-Age is over: servers choose it with that in mind.
- The server's side needs no cache: it answers a request that names the current ETag with 2.03 (RFC 7252 §5.10.6.2),
  which is what makes a stale response cheap to refresh.

## What would change this

A forward-proxy (coap-core-7) keeps responses for many clients. It needs the rules of RFC 7252 §5.7 on top, a bound per
client, and errors; the store and its key can serve it, the client's policy cannot. Keeping notifications needs their time
of arrival from the endpoint and can be added without a change of the API.
