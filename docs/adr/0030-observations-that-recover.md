# 0030. Observations that recover, and sockets that are replaced

Date: 2027-01-01. Status: accepted. RFC 7641 §3.3.1, roadmap E9, checklist row coap-core-11.

## Context

Over UDP nothing tells an observer that its server restarted, that it was dropped, or that a router on the way forgot the
client. The flow of `observe` then stayed open and silent for ever. The guide had a recipe of 25 lines for that, which
each application would have copied, with a time of silence to choose. And an endpoint ended for good when the system took
its UDP socket away, as iOS does while an application is suspended.

RFC 7641 §3.3.1 lets a client register again once its state is older than its Max-Age, and recommends to wait 5 to 15
seconds longer, so that the clients of a server do not ask all at once.

## Decision: an observation registers again

- **On by default**, over datagrams (`CoapClientConfig.renewObservations`). A flow that is silent for ever after a restart
  looks like a resource that does not change, so nobody would find the setting in time. A server that says how long its
  state is good decides how often its clients ask.
- **After the Max-Age and 5 to 15 seconds, and after a minute at least.** A resource with a Max-Age of one second would
  otherwise cost its observers a request every few seconds when it stops changing.
- **After ten times the download at least**, for a representation in several blocks. Over a slow link it could be too old
  already when it is complete, and the client would download it without end.
- **On the same token** (§3.3.1), so that the server replaces its entry (§4.1) and has one observer, not two. The request
  is Confirmable, since its purpose is to find out whether the server is there.
- **An answer that says the same is no news** and is not emitted. Options and payload are compared, but for Observe,
  Max-Age, Echo and ETag, which may differ in each answer.
- **Only the ACK says that the server got the registration.** Without OSCORE a notification on the same token may be from
  the registration before, as from the network that a phone just left. It is passed on, and the registration goes on being
  sent until it is acknowledged.
- **A registration that waits for its first answer goes out once more when the network changes.** Its retransmissions may
  be over, or the answer may be on its way to the old address.
- **The Observe value of an answer in the ACK starts the order anew** (§3.4): a server that restarted counts from
  somewhere else, and nothing can have overtaken the answer to a request that was just sent. In a separate response the
  value is compared as always.
- **No answer ends the flow** with `TRANSMISSION_TIMEOUT` or `RESPONSE_TIMEOUT`. So does an unverified one
  (`UNVERIFIED_RESPONSE`), as for a first registration. Somebody on the path can thus end an observation with a forged
  4.01 to a registration, which they can do by dropping datagrams as well. ADR 0008 has a dated note.
- **A protected registration through a proxy gets a new token**, and the one before is deregistered. The proxy cannot
  read that both are for the same thing, so a registration on the same token left one more observer at the server each
  time.
- **Not on connections**, whose end tells (RFC 8323 Appendix A.3), and **not in kcoap's forward proxy**, which registers
  again when one of its clients asks for it. **Not with Q-Block** yet.

## Decision: beginning again is a function of its own

`observe` still fails when the server cannot be reached: an application has to be able to show that. `observeWithRetry`
is for those that want to go on. It is an extension on top of `observe`, without a part in the stack.

- It goes on after failures that may pass and after 4.29, 5.00, 5.02, 5.03 and 5.04, and ends with all others.
- The pause doubles from 2 seconds to a minute, with up to half as much again by chance.
- New keys are the application's. `renewKeys` runs when two registrations in a row were refused. One refusal may have
  another reason: newer keys from another observation of the same server, or a registration that was sent again from a new
  address, which the server takes for a replay. When there are no keys to send a registration with, one failure is enough.
- What cannot work ends the flow: three downloads in a row that failed, or a name without a resolver for it. A wait that
  the server asks for counts for an hour at most, since without OSCORE anybody may have asked.

## Decision: the application says that the network changed

`CoapEndpoint.networkChanged()` has observations over UDP register again, sends a Ping on each connection that the
endpoint opened, and ends the pauses of `observeWithRetry`. The endpoint counts the calls, so that one that comes while
somebody is busy is not lost. kcoap does not listen to the system itself: on Android that
needs a `Context` and a permission, and each system reports other things as a change.

## Decision: a transport that opens the next one

`ReopeningTransport` wraps what a function opens, and calls that function again when `receive` fails. It closes the old
one first, so that a server gets its port back. The endpoint sees `DatagramEvent.LocalAddressChanged` and acts as after
`networkChanged()`. What is sent meanwhile counts as lost, and CoAP sends Confirmable messages again. A POST may run twice
then, as the server does not recognize it from another port (RFC 7252 §4.5). The KDoc says so.

- **Not the default.** An endpoint does not know how its transport was made, and for a server the address may be wrong now.
- **Not for DTLS.** Its sessions end with the transport, and the endpoint would have to hear of each.

## Alternatives considered

- **Registering again in `observeWithRetry` only.** Rejected: plain `observe` would stay silent for ever, and two
  collectors of one resource would differ in what they hear.
- **Asking with a GET and registering only if the state differs.** Rejected: the server may have the same state and no
  observer, which is what has to be found out.
- **Comparing the ETag of a large representation**, to spare its download when nothing changed. Rejected for now: a
  server may number its ETags and begin again when it restarts, which is the case that matters here, and then the client
  would take another state for the one it has.
- **A new endpoint after a failure**, as before. It stays possible, but every collector and every key has to move over.

## Consequences

- Clients of 0.2.0-rc1 that observe send one request more for each Max-Age in which nothing changed, and download a large
  representation again with it. `renewObservations = false` brings the old behavior back.
- A flow of `observe` may now fail where it was silent. An application that only collects has to handle that, or to use
  `observeWithRetry`.
- After a registration on a new token through a proxy a change that comes at that moment may be emitted twice.
- `DatagramEvent` has one more case. Code with an exhaustive `when` over it needs a branch.
- Not tested on a phone. Tests close real sockets on the JVM and native targets, and restart libcoap's server.
