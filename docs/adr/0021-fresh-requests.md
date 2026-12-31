# 0021. Resources that ask for fresh requests

Date: 2026-12-24, values sent with a success 2026-12-25. Status: accepted. Checklist row coap-core-16.

## Context

OSCORE keeps a protected request from being read, changed or processed twice. It does not keep it from being late: an
attacker on the path who holds back "open the door" can deliver it an hour later, and the replay window has never seen
it. RFC 9175 §2.3 has the server answer such a request with 4.01 and an Echo value, and process it only when the client
returns that value, which shows that the request was made after the value was. kcoap's client did its part; the server
used Echo for a client's address only (§2.4 item 3).

## Decision

- **A setting on the resource.** `CoapResource.freshness`, a `RequestFreshness(within, methods)`, inherited like the
  `AccessPolicy`. By default it covers every method but GET and FETCH (§2.4 item 1 names the unsafe ones). Nothing asks
  for freshness unless the application says so. `expireEchoValues()` refuses every value given out so far, which with an
  endless `within` is the event-based freshness of §2.3.
- **Random values with the time they were made** (Appendix A, method 1), 9 bytes from the platform's CSPRNG. A resource
  has at most four and shares them between its clients: the newest is handed out again until a quarter of `within` is
  over, so a client has at least the other three to return it. Nothing is kept per client, and a flood of requests fills
  nothing and drops no value a client may still use.
- **A value is no credential.** It is accepted from any client and security context, for the resource whose setting made
  it. §2.3 allows the same value for several clients, and it proves only when a request was made, whoever got it first:
  nobody can put it into somebody else's delayed request, which that sender's keys protect. To bind it to a client would
  take state per client, which a flood fills, or a MAC, and so a crypto module (ADR 0015). The price: a client that may
  use the resource can tell from a changed value that another one was asked there recently.
- **Only a protected request can be fresh**: one that message security verified, or that came over DTLS or TLS. §2.3 has
  the value integrity protected; in the clear anyone on the path could add it. Any other covered request gets a 4.01
  without Echo. That departs from a SHOULD of §2.3, since the value would prove nothing.
- **Its own store.** kcoap has Echo values for three other questions: whether a client receives at its address
  (`AddressVerification`), whether an OSCORE context lost its replay window (RFC 8613 Appendix B.1.2), and whether an
  EDHOC client receives at its address. None of them proves a recent request, so no store takes the values of another.
- **Policy, freshness, state.** The `AccessPolicy` decides first, so a refused caller learns nothing about the setting,
  and it is asked again for the repeat. Freshness is checked before anything is kept for the request or acts on it. Two
  things need none: a later block of a response that is still kept, which runs no handler, and the end of one's own
  observation, which nothing else would end on a connection (RFC 8323 §7.4).
- **Every block of an upload is checked.** With the first and the last only, a block held back from an upload that was
  given up would get into a later one with the same options, and the handler would run on a body of both. So that an
  upload costs one round trip more and not one per block, `CoapClient` carries the value through its blocks (§2.3: "MAY
  include the same Echo option value in several different requests").
- **A success brings the next value** (§2.3: "An Echo option MAY be sent with a successful response"), so a client that
  sends one request after the other is asked once and not each time. `CoapClient` keeps the newest value of each server,
  for up to 64 of them, and returns it once, in its next request. That request may not have needed it; then the server
  asks. Where the value would make a message too large it is left out.
- **A value goes back only where it came from.** §2.3 makes that a MUST and counts the security association as part of
  the endpoint. The client keeps a value with the link it came over, which is a connection, or a DTLS session and epoch,
  and with the name that message security gives its context (`cacheScope`, ADR 0020). It asks for the name before it
  protects a request and compares it again afterwards, since a context may be replaced in between; then the request is
  protected once more without the value. This holds in the middle of an upload too. A security layer that gives no name
  has its values returned by the repeat and the blocks of the same request only, never by the next one.
- **No Q-Block for covered requests.** The server answers as where Q-Block is off (RFC 9177 §4.1), and the client falls
  back to Block1 and Block2, where the check is in one place.
- **The 4.01 ignores No-Response and has Max-Age 0.** A client that wants no 4.xx could never be served otherwise; RFC
  7967 §1.1 lets a server ignore the option. The repeat keeps it, so the final response is suppressed as asked. Without
  Max-Age 0 a cache could answer the repeat with the old value, since Echo is not part of the cache key.
- **The client answers two challenges**, never twice with the same value. A restarted OSCORE server asks once for its
  replay window and once for the resource. A repeat is safe for POST as well: a verified 4.01 with Echo says that the
  request was not processed.

## Alternatives considered

- **Values with a MAC over the time** (Appendix A, method 2) need no list, but a key and a crypto module. **A counter**
  (method 3) "cannot be used to show client aliveness".
- **The values of the address check.** They go out in the clear, belong to an address and do not say when a request was
  made.
- **Freshness inside the Q-Block layer**: much code for a rare pair of options.
- **Freshness before the policy**: strangers would learn which resources ask for it.

## Consequences

- The first protected request costs one round trip more, and so does one that comes after `within`, or after a request
  that got no value back, such as a GET.
- A security association that is replaced in the middle of an upload costs a round trip more: the next block goes
  without the value and is asked for one. The server keeps an upload for the identity that began it, so under another
  one it answers that block with 4.08, and the client sends the whole body again, once.
- On a server without message security, or behind a proxy that ends TLS (ADR 0010), a covered request always gets the
  bare 4.01.
- After a restart all values are gone, and clients are asked again. A clock that stands still while the device sleeps
  makes old values look young: such an application calls `expireEchoValues()` when it wakes up.
- A client of kcoap 0.1.0 repeats every block of an upload. It is slower and works, except for the first request to a
  restarted OSCORE server, whose second 4.01 its caller gets.
- libcoap 4.3.5b answers one challenge to a request, but not two. In an upload it repeats a later block with the payload
  of the first one. The server compares a repeat with what it refused and ends such an upload with 4.08, rather than run
  the handler on a body nobody sent (`StackOscoreInteropTest`). The price: a block without an Echo value that was held
  back since an older upload can end a newer one, though never get into it. Whoever holds back messages can end an
  upload anyway, by not delivering them.
