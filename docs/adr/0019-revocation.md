# 0019. Observations end when their context or permission does

Date: 2026-12-24. Status: accepted. Findings SEC-2, SEC-9, CO-7 and CO-10 of the 0.2.0 review; checklist rows coap-core-11
and edhoc-oscore-x5. Extends [0008](0008-fail-closed-message-security.md), and replaces the sentence
"`InMemoryContextRepository` has no bound" of [0013](0013-durable-state-is-the-applications.md).

## Context

A server asked who a client is, and what it may do, when a request came in. An observation (RFC 7641) is one request
with answers for as long as both sides like. In 0.1.0 its notifications kept coming after the application had removed the
client's OSCORE context, and after its access policy had begun to refuse the client: revoking a client did not take back
what it was already subscribed to. In the other direction, `InMemoryContextRepository`, which the examples give to
`EdhocServer`, kept a context for every handshake ever made.

## Decision

- **The server asks, before each notification.** `UnprotectedRequest.isCurrent()`, a new member of the SPI, says
  whether the security context of a registration is still in force. `OscoreServer` looks the context up in its
  repository again. Every repository can answer that, so no implementation gets a new duty. Two lookups decide, by what
  the request carried and by the context's own IDs, since a repository may know only one of the two. The result must be
  the same instance: a context derived again under the same IDs replaces the old one, whose sequence numbers must not
  go on.
- **`OscoreServer` enforces it as well.** Once the context is gone it protects no response to a request after the first:
  no notification, and no later set of a Q-Block2 body, which would go out by itself (RFC 9177 §4.4).
  So a decorator of `UnprotectedRequest` that does not forward the question fails closed.
- **A context that is gone ends the observation without a message.** RFC 7641 §4.2 says the server SHOULD send a last
  notification with an error. That one would have to be protected (RFC 8613 §8.3), with a new sequence number of the very
  context that was withdrawn, and an unprotected one is nothing a kcoap client acts on (0008). The client learns it at
  its next request or registration, which gets the unprotected 4.01 of RFC 8613 §8.2.
- **The access policy is asked before each notification's handler runs**, with the registration's method, path and
  identities. One that refuses ends the observation with what a GET would get now: 4.01, or 4.03 for a client with an
  identity, protected. Which policy governs is looked up at that moment, so it may have moved to another resource.
- **`CoapServer.recheckObservations()` asks both questions now**, for resources that rarely change and for an application
  that wants to tell the client. It returns at once: a version that waited could not be called in a handler.
- **An ending is a Confirmable message of its own.** It waits for an outstanding notification instead of taking its place,
  where an acknowledgement of the older message could drop it.
- **Notifications keep the Content-Format of the registration's response and honour its Accept**, as RFC 7641 §4.2 asks.
  A handler that does not gets its observers a 4.06 and ends their observations. No Content-Format and one are different;
  a 2.03 has no representation and says nothing.
- **`InMemoryContextRepository` tells configuration from what peers cause.** Contexts put in with `add` are never evicted
  and never expire. Those put in with `addIfAbsent` are bounded, 20 000 by default, which is twice the default bound of
  observers. A further one evicts the oldest that was not used lately, by the second-chance algorithm. Used means a request
  that was verified and is no replay, or one that this side sent: 'kid' travels in the clear, so a lookup proves nothing.
- **A context with a live observation is never evicted.** A quiet alarm observation belongs to the context used least, and
  its client would hear nothing more without being told. When all are observed, the new handshake fails. The stack tells
  message security when an observation begins and ends (`onObservationAdded`, `onObservationRemoved`).
- **A lifetime for established contexts is optional and off.** RFC 9528 sets none and leaves revocation to the application
  (§9.8). It counts from the handshake, use does not extend it, and it ends observations too.

## Alternatives

- **An event from the repository to the server.** Rejected: a new duty for every repository, and one that misses it leaves
  the observation running.
- **`endObservations(identity)`.** Rejected: it misses observers without an identity, such as those of DTLS, and ends what
  is still permitted.
- **A last unprotected error when the context is gone.** Rejected: anybody could forge it, so no client may act on it.
- **Asking only `isCurrent()`.** Rejected: a decorator that does not forward it would fail open.
- **Least recently used by a callback of the repository.** Rejected: a decorator that misses the callback turns it into
  first in, first out, which evicts contexts in use; and it takes the repository's lock once more per request.
- **Replacing a client's old context when it runs EDHOC again.** Rejected as a default: devices may share a credential.
  `OneContextPerCredential` of kcoap-edhoc-oscore does it where each device has a credential of its own.
- **An idle timeout.** Rejected: silence is what many observers are for.

## Consequences

- A policy is asked more often: once for each notification and observer. It should be quick, as 0008 says already.
- A notification costs two lookups in the repository, and each further Q-Block2 block one, or twice as many where the
  first lookup finds nothing. An application whose repository is a database keeps contexts in memory in front of it.
- A repository must return the same instance for a context as long as that is in force. One that builds a new
  `SecurityContext` for each `find` was never safe, since two of them repeat nonces; now its observations end as well.
- A context removed before its observation has ended leaves the client without a last message. To tell it, withdraw the
  right in the policy, call `recheckObservations()`, and remove the context after that.
- After EDHOC_KeyUpdate the application replaces the context itself, since only it knows when both sides have updated; the
  kcoap-edhoc-oscore README shows how.
