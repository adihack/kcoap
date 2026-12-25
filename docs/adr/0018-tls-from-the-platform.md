# 0018. TLS for `coaps+tcp` from the platform: JSSE on the JVM and Android, client and server

Date: 2026-12-24. Status: accepted. Finding TR-10 of the 0.2.0 review; checklist row coap-core-x9. Takes the place of
the "Later" part of [ADR 0010](0010-server-side-tls.md)'s decision and of its choice of module.

## Context

0.1.0 opened `coaps+tcp` connections with ktor-network-tls, on the JVM and Android only. What that library has, checked
at 3.6.1, is less than RFC 8323 asks for:

- It sends no ALPN. RFC 8323 §8.2 has the client offer `coap` on every port but 5684, and give up if the server does not
  select it, so kcoap could follow the RFC on that one port only.
- TLS 1.2 only, in ktor's own implementation, without the extended master secret (RFC 7627) and the renegotiation
  indication (RFC 5746) that RFC 9325 §3.5 requires of it.
- It has no server side, so kcoap had none, and no way to admit a client by its certificate.
- A read that fails ends the stream as if the peer had closed it (0.2.0 review), so an application cannot tell a whole
  exchange from one that was cut off.

ADR 0010 left a listener on JSSE's `SSLEngine` for later, in a module of its own, until somebody needs ALPN or client
certificates. RFC 8323 itself needs the first, so its trigger had been met from the start.

## Decision

- **JSSE does the TLS, for clients and servers.** `KtorTlsConnector` keeps its name, its constructor and its
  configuration, and drives an `SSLEngine` in place of ktor-network-tls. `KtorTlsListener` is new and is the same engine
  from the other side. TLS 1.3 and 1.2, the suites RFC 9325 §4.2 recommends, ALPN `coap`, SNI, client certificates.
- **The engine, not `SSLSocket`.** `SSLEngine` works on bytes in memory, so TLS runs over the connections
  `KtorTcpConnector` and `KtorTcpListener` use: the same address handling, the same selector and the same way to close,
  and no thread per connection. The price is `TlsStream`, about 250 lines that move records between the two.
- **In kcoap-transport-ktor's `jvmMain`,** not in a module of its own. JSSE is part of the platform, so nobody gets a
  dependency for TLS they do not use, and ktor-network-tls leaves the module's dependencies.
- **ALPN by reflection.** `SSLParameters.setApplicationProtocols` and `SSLEngine.getApplicationProtocol` exist from
  Android API level 29 on, and kcoap's minimum is 26. Below 29 the connector and the listener work on port 5684, where
  §8.2 lets a connection do without ALPN, and refuse other ports with an error that says why, unless
  `allowsAnyPortWithoutAlpn` is set.
- **Strict by default.** Without `coap` negotiated, a port other than 5684 is refused on both sides. §8.2 obliges the
  client; for a server it says that the endpoint must be ALPN enabled, and refusing a client that does not offer it is
  kcoap's reading. A renegotiation ends the connection (RFC 9325 §3.5 allows that), a stream without close_notify ends
  in an error, and TLS 1.0 and 1.1 are not offered even where the platform still has them.
- **The server's name is checked by kcoap, as before** (RFC 9525 §6), and on Android with the platform's host-aware
  check. JSSE's own check by `endpointIdentificationAlgorithm` implements the older HTTPS rules, which fall back to the
  Common Name.
- **The client resumes no session.** Each connection has a full handshake, so the pinning hook and the name check see
  the certificate every time. The server lets clients resume for an hour, and reports the certificate of the first
  handshake as the identity.

## Alternatives considered

- **Stay with ktor-network-tls**, and wait for ALPN and TLS 1.3 there. No server side is in sight, the RFC's MUST would
  stay unmet, and it is a second TLS implementation next to one the platform's vendor keeps patched.
- **Bouncy Castle's TLS (`bctls`).** It has what JSSE lacks, the PreSharedKey and RawPublicKey modes of RFC 8323 §9.1
  and the CCM_8 suites, but it would be a dependency of every JVM and Android user of the transports. It remains the
  option if those modes are needed over TLS before kcoap's own engine has them.
- **A module of its own**, as ADR 0010 planned. `KtorTlsConnector` is in kcoap-transport-ktor since 0.1.0 and has to
  stay there, so the module would have held the listener alone and shared the connector's internals across a module
  boundary.
- **`SSLSocket`.** Simpler, but it blocks a thread per connection and per direction, and needs its own sockets.

## Kotlin/Native and the web

Nothing changes there: `coaps+tcp` stays unavailable on Linux native and Apple platforms, and servers there terminate
TLS at a reverse proxy (ADR 0010). ktor-network-tls compiles for these targets but its handshake throws;
`NativeTlsUnavailableTest` keeps the library as a test dependency to notice when that changes. The way to TLS on Apple
platforms is Network.framework (roadmap E10), behind the same `Connector` and `ConnectionListener`; for Linux native
nothing is planned. Browsers have `coaps+ws` only.

## Consequences

- `coaps+tcp` servers and clients on the JVM meet RFC 8323 §8.2 on every port, and a server can authorize by the
  client's certificate (`AccessPolicy.Authenticated`, `PeerIdentity.Certificate`).
- The TLS versions, algorithms and trust store are the installed platform's, with its updates and its restrictions
  (`jdk.tls.disabledAlgorithms`). Certificate mode only.
- A `coaps+tcp` server that does not select `coap` on a port other than 5684 was reached with
  `allowsAnyPortWithoutAlpn` in 0.1.0 and still is.
- An abrupt end that 0.1.0 took for the end of the stream is an error now, `CONNECTION_CLOSED` at the CoAP layer with
  the reason as its cause.
- `coaps+ws` is not part of this: the WebSocket connector uses its ktor engine's TLS (docs/platforms.md).
- Android runs this code with its own provider, Conscrypt, whose engine reports its states in other ways than the JDK's.
  The tests run on both, with Conscrypt built for a JVM, and on Android emulators with the system's own, whose
  versions differ from each other too: 8.0 never takes a record that is too long, 8.1 throws for a close_notify, and
  neither sends one. `checkAndroidApi` keeps the calls within API level 26.
