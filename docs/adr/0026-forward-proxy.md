# 0026. The forward proxy is kcoap's own server and client, and what it may reach is the application's decision

Date: 2026-12-31. Status: accepted. Checklist rows coap-core-7 and coap-core-17.

## Context

A browser has no UDP, and most devices speak CoAP over nothing else. RFC 7252 §5.7.2 gives the job to a forward proxy:
a client names the server it means in Proxy-Uri, or in Proxy-Scheme with Uri-Host and Uri-Port, and the proxy asks that
server for it. ADR 0009 used libcoap's, which reaches one port of one host, and the tests added the options by hand.

Forwarding itself is a page of code. The rest is what makes it hard. A proxy sends requests with its own address, from
inside its network, for strangers: that is a request forgery by design. Whoever owns a DNS name chooses where it leads,
and may answer differently the second time. A UDP client can lie about its address, and then the proxy attacks for it.
And two sides have to be kept apart that look alike: tokens, Message IDs, block sizes and observations.

## Decision

**The client's half**

- **`CoapClientConfig.proxy`** sends every request of a client to the proxy, with Proxy-Scheme and not Proxy-Uri: under
  OSCORE the first leaves the path inside without rewriting anything (RFC 8613 §4.1.3.3), and libcoap 4.3.5b drops the
  second under OSCORE. Uri-Host and Uri-Port are there whenever they differ from the proxy's (§6.4 steps 5 and 7,
  §6.5). What the client remembers about a server (responses, Echo values, security contexts) it keeps for the server a
  request is for, not for the address it goes to.
- **An OSCORE request that wants no response says so outside too** (RFC 8613 §4.1.3.6, a MAY), or each would hold a
  place in the proxy until it gives up.
- **No BERT in uploads under OSCORE.** BERT is agreed on by two neighbours on a connection (RFC 8323 §6). A block inside
  the protection reaches the server as it is, though, and one on UDP has to refuse it (RFC 7959 §2.2). So a protected
  request with a proxy option has blocks of at most 1024 bytes, whoever wrote that option. A server on a connection
  does not see that somebody is between, so it may send BERT blocks to a client that is on UDP behind another proxy;
  `maxBlockSize = 512` has it send none.

**The proxy's half: `CoapServerConfig.proxy = ForwardProxy(addresses, policy, upstream)`**

- **A forwarded request is a resource of the server that nobody can find** (`ProxiedResource`), and asking the server
  behind it is its handler. So separate responses, block-wise transfer, observers, deduplication and their limits are
  the ones every request has, tested as they are, and the proxy's side to the servers is an ordinary `CoapClient`. Each
  side has its own tokens, Message IDs, block sizes and transport.
- **Decided before message security.** A request for another server is not this server's to decrypt. Its Outer Blocks
  are to the proxy the blocks of any body: it puts them together, and cuts the message again for the next hop if that
  needs it (RFC 8613 §4.1.3.4.2). A request that names one of `addresses` is a local one (§5.7.2, a MUST).
- **`policy` has no default.** `ProxyTargets` permits the servers and networks it lists, and never loopback or
  link-local by a name or a network. A policy is asked twice: about the target as written, before any lookup, so that
  nobody can ask the proxy which names exist; and about the address the name led to, which is then the one used, with no
  second lookup in between. IPv4 addresses inside IPv6 ones are unpacked for refusing, never for permitting. Multicast,
  `0.0.0.0/8` and the proxy's own addresses are refused whatever a policy says. Notifications ask it again.
- **One answer for every refusal**: 5.05 and the same text. 5.02, 5.03 and 5.04 have a fixed text each. The reason is in
  the log at DEBUG.
- **A client over UDP shows that it receives at its address first** (RFC 9175 §2.3): 4.01 with Echo, before a name is
  looked up. An OSCORE client must not act on an unprotected 4.01, so those requests go on without, but share a few
  places of their own, give way to everybody else and never take the place of a client that did show it.
- **That holds for everything a forwarded request takes**, not for its place alone. The blocks of a body come before
  the place, and the blocks of the answer and the observer after it, so these have places of their own for such
  requests too. What deduplication remembers of one may go when room is short: its server refuses a copy.
- **Places for requests in progress**: 128 in total, 16 per client, 8 per server. At a full limit that clients share,
  the oldest request of the client with the most gives way, if it has more than the newcomer would. So one client cannot
  shut the others out, and a quiet server cannot take all places. A UDP client counts by its address without the port,
  and with IPv6 by the first 64 bits, of which one party has all the rest. What gave way gets 5.03, but 5.04 when it is
  a POST or PATCH that went out: 5.03 has clients send again, and the server may have run it.
- **A share of the messages** (RFC 7252 §4.4). To a server the proxy is one endpoint with 65,536 Message IDs in 247
  seconds, and places alone do not keep a fast client from using them up. So a client gets a quarter, for one server and
  for all, and then 4.29 until its time is over. What is under way may take as many again, so that a body does not break
  off just because it was the last one begun.
- **Observe: one registration per resource and server** (RFC 7641 §5, a MUST), held by the proxy's client. A client
  that joins gets a fresh answer of its own by a plain GET, not the state that the others have had for a while. When
  that state is past its Max-Age, the proxy registers again on the same token, since the server may have restarted.
  Max-Age goes down by the time a representation was here. Under OSCORE every client has a registration of its own,
  because nobody else can read the notifications, and only its own protected deregistration ends it at the server
  (RFC 8613 §4.1.3.5.1). A GET with a body and a request with If-None-Match share none either, as the server may answer
  them differently.
- **A deregistration under OSCORE goes on over the token of the observation**, if it names the same server and the
  policy permits it now, and is else a request like any other.
- **The client says whether it was its own, not the answer.** A server that lost its keys refuses the client's own
  deregistration without protection. It protects its answer to a request of any other client of its, and to one from
  before a restart (RFC 8613 Appendix B.2), which somebody may send with the address and the token of the one that
  observes. So on a connection, and in a DTLS session with an identity, where nobody else can send, the observation
  ends here after the answer, whatever that is. Over UDP the client gets its last notification once more, Confirmable,
  and again after MAX_TRANSMIT_SPAN (45 seconds): one that has ended the observation answers with a Reset (RFC 7641
  §3.6), one that is gone not at all, and one that still observes knows the notification and acknowledges it. Forged
  deregistrations cause no more than these two in that time, however many they are.
- **What is not protected changes nothing that is**, over UDP: a plain deregistration or registration leaves an
  observation under OSCORE on the same token alone, as [ADR 0008](0008-fail-closed-message-security.md) has it for the
  server's own.
- **An OSCORE registration without a place is refused with 5.03.** Forwarded without its outer Observe option it would
  still register at the server, as the option is also inside (RFC 8613 §4.1.3.5.1), and the client would wait for
  notifications that nobody passes on.
- **At the limit of observations the one that was silent longest goes**, after a day at least. Nobody can tell whether
  anybody is still there on either side of it. Without such a one the rule is that for requests: the oldest one of the
  client with the most, and those of unverified clients, which have a limit of their own, first.
- **A client that asks again causes no notifications to others.** The proxy renews one registration at most once a
  minute, however short its Max-Age is, and passes an answer to that on only if the state changed.
- **Hop-Limit** (RFC 8768) is checked, counted down and added, 16 if there is none. A 5.08 gets this proxy's name in
  front, and one that has it already is a loop and goes no further. The name is random unless it is set, as it tells
  strangers something about the operator.
- **Options by their number** (§5.4.2, §5.7.1): an unknown one goes on when it is Safe-to-Forward, and leads to 4.02 in
  a request and 5.02 in a response when it is not. Echo is the client's and goes on, but for the value that is the
  proxy's own (RFC 9175 §2.3).

## Alternatives considered

- **A proxy as a module of its own.** It would need the server's block-wise transfers, observers and limits, which are
  internal, or would write them again. The JAR of `kcoap-coap` grows by a tenth, 160 KB, to 1.8 MB, for both halves,
  and none of it runs without the settings.
- **A handler of the application, with a helper.** It cannot see a request before message security, nor an
  observation's end, and it puts the checks of the address into every application's hands.
- **A default policy that permits private networks.** Those are where the devices are, and also routers, printers and
  the gateway's own services.
- **A cache in the proxy** (§5.7.1, a MAY). It would save requests to slow devices, but responses for several clients
  need other rules than those of one client (ADR 0020), and OSCORE messages cannot be cached at all. Later, if somebody
  needs it.
- **A reverse proxy.** `CoapServer` and `CoapClient` make one in a few lines, for the resources an application wants to
  show. What a general one would need beyond that is not clear yet.
- **HTTP** (RFC 8075), and servers over TCP, TLS or DTLS behind the proxy: other protocols, or no user so far.

## Consequences

- To the servers all clients are one: the proxy. Their limits per peer count it as one, 32 observers and 8 handshakes of
  EDHOC with kcoap's defaults, and their access policies must not trust its address. Nor does a server know whose message
  goes on with a handshake of EDHOC: a C_R of 6 random bytes, which the server's configuration has to ask for, keeps
  others from ending it.
- The proxy sees everything that OSCORE does not protect, and for protected messages the server, the size and the time.
- What the proxy says itself is not protected. An OSCORE client ends a request on an unprotected 5.04 with
  `UNVERIFIED_RESPONSE`, but does not believe one that ends an observation, and hears of that only by its silence.
- Over UDP nothing tells the proxy that a server was restarted and has forgotten its registration. Clients see that
  Max-Age has passed, and have to register again, as without a proxy.
- A notification of more than 64 KiB ends the observation with its representation, which has no Observe option.
- An OSCORE message may come from a forged address, and what the server answers goes there. The proxy cuts off what is
  not protected and much larger than the request, but cannot tell a replayed request with a large protected answer.
- A registration under OSCORE takes the place of the one on its token (RFC 7641 §4.1, a MUST). The server behind the
  proxy could tell that it is from another of its clients, but the proxy cannot. So a client of that server that sees
  the token of another one and forges its address can end that one's observation, which then only falls silent.
- The proxy fetches a whole body before the client gets its first block, up to `maxResponseBodySize`, so a small request
  may cost a slow network much. Passing single blocks on would cost less there, but Block-wise is each side's own here,
  and a client that asks for a later block of a body that is not kept any more has it fetched again.
- A request without Uri-Host or Uri-Port is for where it was sent to, which no transport here says. Where several of the
  proxy's `addresses` may be meant it gets 4.00.
- A WebSocket or TCP client counts per connection. Whoever may open many connections has as many clients' places, so a
  proxy that strangers reach needs a bound on connections in front of it.
- The upstream client does not use Q-Block, and Q-Block options lead to 4.02 (RFC 9177 marks them unsafe). A large
  transfer through the proxy goes with Block1 and Block2, which costs a round trip to the device for each block, and is
  held to `maxResponseBodySize` and the server's `maxRequestBodySize`.
