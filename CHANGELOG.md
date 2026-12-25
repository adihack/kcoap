# Changelog

All notable changes to kcoap. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a minor version may break the
API; every breaking change is listed here with a migration note.

## Unreleased

**Do not use 0.1.0.** *Security* lists more than 30 weaknesses in it. With some of them anybody who reaches a server
can stop it, and with others somebody on the path gets past the protection that you switched on. 0.2.0 closes them,
but for what is marked *Not fixed* there.

0.2.0 is about one thing: a server or client that stays up and stays right when peers are hostile, slow or broken and
networks lose, repeat and hold back messages. It also brings:

- **`coaps+tcp` as a server too**, with client certificates, on the platform's own TLS, on the JVM and Android;
- **validation of X.509 certificate chains**, in the same common code on every target;
- **revocation**: a client that loses its right or its security context gets no more notifications;
- **resources that ask for fresh requests**, so that a command somebody held back does nothing when it comes late;
- **a response cache** in the client, off by default;
- **[a guide for running a server](docs/operating.md)**: limits, metrics, restarts, keys, upgrades.

**What is still missing:** DTLS, so no `coaps://` (OSCORE and EDHOC protect `coap://`); `coaps+tcp` on Linux native
and Apple; a `coaps+ws` server without a proxy in front; revocation checks and RSA for certificates; CoAP proxies and
multicast. OSCORE with pre-shared keys needs a store for its sequence numbers that the application brings. kcoap has
not run on an Android device or an iPhone yet, and nobody outside the project has audited it. The
[README](README.md#protocol-support) has the state of each protocol, the [checklist](docs/checklist.md) every open
point.

**Upgrading:** the API and some defaults change; every change has a migration note. Update servers before clients: a
0.1.0 server answers 4.08 when a 0.2.0 client uploads a body in blocks with If-None-Match.

These notes are short. The long version of most entries, with the reasons, is in [this file as of
2026-12-25](https://github.com/adihack/kcoap/blob/254dde0fa8a1cee63d441c64a0a17f4b9ac5de01/CHANGELOG.md).

### Security

Every entry is a weakness of 0.1.0, on every target unless it names some. The modules that had it are in parentheses;
update all modules together, with the [BOM](kcoap-bom/README.md).

CoAP servers:

- **One client that did not read its responses could stop the server for everybody**, over TCP, TLS and WebSockets.
  Its requests kept all handlers busy, and the answers to its Pings filled the memory. A connection now gets half of
  the handlers at most, and one whose client takes no data for a minute is dropped. (kcoap-coap)
- **Clients that registered an observation and disconnected at once could keep others from observing**, over TCP, TLS
  and WebSockets: their observers stayed until the resource next changed and used up the limits. (kcoap-coap)
- **One client, or a flood of first blocks from forged addresses, could end the block-wise transfers of everybody
  else.** A client that has many now loses its own first. (kcoap-coap)
- **A request with an 8-byte No-Response option got no answer and wrote a stack trace to the log.** (kcoap-coap)
- **A client that the access policy no longer permits went on receiving notifications.** The policy is now asked
  before each one, and the observation ends with a protected 4.03. *Migration:* keep a policy of your own quick.
  (kcoap-coap)
- **A peer could fill the log**, with a stack trace in each record, for example by announcing a Max-Message-Size that
  no answer fits. These lines are at DEBUG now. *Migration:* count `EndpointEvent.LimitReached` where an alert matched
  "Could not send" or "Could not answer". (kcoap-coap)
- **Any web page could use a WebSocket server through its visitor's browser**, also one bound to 127.0.0.1 or in a
  home network. A `KtorWebSocketListener` now refuses pages of other origins with 403 (RFC 6455 §10.2, [ADR
  0023](docs/adr/0023-web-origins.md)). *Migration:* list the pages that come from elsewhere, and any page over `http`
  under a host name, in `allowedOrigins`; a reverse proxy has to pass the browser's `Host` on.
  (kcoap-transport-ktor-websocket-server)

CoAP clients:

- **`security = security` in `CoapClientConfig { }` sent plain CoAP**, where the value was a property of your own
  class: the name meant the option itself, which stayed unset. `access = access` in a resource and `payloadDumps` in
  `LogConfig` had the same trap. These options can only be set now, so the mistake does not compile. *Migration:*
  write `security = this@YourClass.security`, or give the value another name. (kcoap-coap, kcoap-common)
- **Blocks of two uploads to one resource could mix, under OSCORE too.** When an upload failed or was cancelled, and
  the network or somebody on the path had held one of its blocks back, the block could end up in the next upload,
  which the server then acknowledged. The client now marks the later one with a Request-Tag (RFC 9175 §3.5).
  (kcoap-coap)
- **A forged Reset made a client with Q-Block under OSCORE send a protected POST or PATCH twice**, and its handler ran
  twice. The request now fails with `RESET`. Only with `QBlockClientConfig.withMessageSecurity`, which is off by
  default. *Migration:* use `QBlockMode.PROBE` for servers that may not have Q-Block. (kcoap-coap)
- **A proxy that terminates TLS could forge the answer to an OSCORE request** over `coaps+tcp` or `coaps+ws`, with a
  plaintext response that came while the request was still being protected. On any transport a forged response could
  complete the end of a protected observation. (kcoap-coap)
- **A server could keep a download going for ever** with empty blocks that announce more. (kcoap-coap)
- **`.` and `..` in a URI went to the server as they were**, which may map a path onto files. `CoapUri` resolves them
  (RFC 3986 §5.2.4), and `OptionSet.Builder` refuses them. (kcoap-coap-message)

OSCORE:

- **A client whose security context was removed or replaced went on receiving notifications**, protected with the old
  context. Its observations end now, without a message to it ([revoking a
  client](docs/guide-client-server.md#revoking-a-client)). (kcoap-oscore, kcoap-coap)
- **A context that had used up its sequence numbers went on answering requests.** It stops for good (RFC 8613 §7.2.1),
  and the server answers 4.01. (kcoap-oscore)
- **A message that already had an OSCORE option was protected without it**, so the receiver took the ciphertext of
  another layer for a verified payload. It is refused with `OscoreError.ALREADY_PROTECTED`. *Migration:* a handler
  that copies the options of an upstream response leaves this one out. (kcoap-oscore)
- **A request with a `kid` of 9 bytes or more, from anybody, made an `OscoreServer` fail with an index error**, 5.00
  and a stack trace in the log, where a `SecurityContextRepository` of your own answers every `kid` with its one
  context. It gets 4.01 now. `InMemoryContextRepository` was not affected. (kcoap-oscore)
- **The log showed the path of protected requests**, which OSCORE encrypts on the wire. (kcoap-coap, kcoap-oscore)

EDHOC, COSE and cryptography:

- **A few forged first messages a second locked every new client out of an EDHOC server over UDP**, and each cost it a
  key generation and a signature. Once half of `maxPendingSessions` is taken, a client has to prove its address with
  an Echo option first. *Migration:* clients without Echo fail while the server is that busy, and so does a 0.1.0
  client whose first message takes several blocks; an `addressVerificationThreshold` above `maxPendingSessions` turns
  the check off. (kcoap-edhoc-oscore)
- **An EDHOC request could allocate 160 times its size before the client was authenticated.** CBOR is now checked
  before it is built, and `EdhocServer` refuses bodies above `maxRequestBodySize`, 32 KiB by default. *Migration:*
  raise it for longer certificate chains. (kcoap-cbor, kcoap-edhoc, kcoap-edhoc-oscore)
- **Contexts of clients that ran EDHOC were kept without a bound**, and each request with an unknown `kid`, which
  anybody can send, searched all of them under a lock. `InMemoryContextRepository` keeps 20 000 now. (kcoap-oscore)
- **Ambiguous keys were accepted**: an `alg` cut to 32 bits or dropped, and maps with one label twice (RFC 9052 §9).
  So were keys whose `key_ops`, `alg` or certificate allows no such use; see *Changed (breaking)*. (kcoap-cose,
  kcoap-edhoc)
- **A `CertificateValidator` trusted every chain for which it threw no exception**, so a check whose result nobody
  looked at let everybody in. It has to answer with the certificate it trusts now; see *Changed (breaking)*.
  (kcoap-crypto, kcoap-edhoc)
- **Derived keys stayed in memory after their last use.** They are wiped, after a failure too. *Migration:* call
  `destroy()` on each `EdhocSession` you take once you need no more keys from it; the OSCORE context has its own.
  (kcoap-crypto, kcoap-edhoc)
- **On the JVM and Android a missing algorithm looked like a forgery.** Where the platform has no ChaCha20-Poly1305 or
  Ed25519, as on old Android versions, valid messages were refused. The backend tries an algorithm before it says that
  it supports it. (kcoap-crypto-default)
- **X25519 and X448 keys of low order were accepted**, which give a shared secret of zeros, and points off the P-256
  and P-384 curves. EDHOC had a check of its own; code that calls `CryptoBackend.keyAgreement` itself had none.
  (kcoap-crypto-default)

Sockets and WebSockets:

- **On Linux native and Apple one empty datagram, from anybody, ended a CoAP endpoint.** (kcoap-transport-ktor)
- **On Linux native and Apple about a thousand connections, from one client, ended the process of a TCP server**, or
  stopped its listener for good where the process may open no more files. A connection too many is refused now, and
  `ReliableTransportConfig.maxConnections` is 900 by default, on every target. *Migration:* raise it on the JVM for more
  clients. **Not fixed for WebSockets** as far as HTTP connections are concerned that never become one: put a reverse
  proxy in front of a native server ([the limit of 1024](docs/platforms.md#udp-and-tcp-sockets-per-target)).
  (kcoap-transport-ktor, kcoap-coap)
- **On Linux native and Apple a server bound to `::1` listened on every interface**, and datagrams and connections to
  an IPv6 host went to the local one. *Migration:* bind to `::` if other hosts are to reach it. **Not fixed for
  WebSockets:** see [sockets per target](docs/platforms.md#udp-and-tcp-sockets-per-target). (kcoap-transport-ktor,
  kcoap-transport-ktor-websocket-server)
- **Hosts such as `010.0.0.1`, `127.1` or `0x7f.1` led to another address than the one they seem to name** (RFC 3986
  §7.4). They are refused. *Migration:* write IPv4 addresses as four decimal numbers. (kcoap-transport-ktor)
- **A WebSocket peer could fill the memory** with frames that nobody read, or with the header of one frame that
  announced 2 GiB. *Migration:* a ktor server or `HttpClient` of your own keeps its settings, so [give it
  limits](kcoap-transport-ktor-websocket/README.md#limits-for-a-client-of-your-own). (kcoap-transport-ktor-websocket,
  kcoap-transport-ktor-websocket-server)
- **A WebSocket client that never reads still holds a socket on ktor's CIO server engine**, outside `maxConnections`.
  kcoap drops the client, but cannot make CIO let go of it. **Not fixed.** *Migration:* put a reverse proxy with a
  send timeout in front of a `coap+ws` server that strangers reach. (kcoap-transport-ktor-websocket-server)

TLS for `coaps+tcp`, JVM and Android (kcoap-transport-ktor):

- **Clients had only TLS 1.2, without the extended master secret and the renegotiation indication** that RFC 9325 §3.5
  requires. They run on the platform's TLS now, with TLS 1.3 where it has that. *Migration:* a server that offers only
  what your JDK disables is refused.
- **A connection that somebody on the path cut looked like one that the server had ended.** It fails with an
  `SSLException` now, the cause of a request's `CONNECTION_CLOSED`.
- **A `CertificatePinner` of your own could see certificates that the server had made itself**, next to its valid one.
  The chain now ends at a trust anchor. `CertificatePinner.publicKeySha256` was not affected.

Not a weakness of 0.1.0, but new for whoever ships kcoap: every library that comes with it is checked for known
vulnerabilities each day, the OpenSSL inside cryptography-kotlin's Linux library included. The 61 advisories for that
one do not reach kcoap; [SECURITY.md](SECURITY.md#vulnerabilities-in-the-libraries-kcoap-uses) says why and how to
replace it.

### Changed (breaking)

Compile everything that uses kcoap again: many constructors and functions have new parameters, and compiled code does
not find the old ones. Keep an `else` in every `when` over an enum or event of kcoap. These enums have new constants:
`EndpointEvent.LimitReached.Limit`, `EndpointEvent.SecurityRejected.Reason`, `EndpointEvent.ObserverRemoved.Reason`
and `OscoreError`.

Requests and resources:

- **`requestTimeout` also covers opening the connection and sending the request.** *Migration:* raise a short one.
- **An observation ends with 4.06 when a notification has another Content-Format than the first response** (RFC 7641
  §4.2). *Migration:* answer an observed request in one format always, and report a problem with an error response.
- **An ETag that a handler sets has to change whenever the representation does.** A request that names the current one
  now gets 2.03 without the body. *Migration:* leave the ETag out where you cannot promise that; one that puts ETags
  into its requests itself has to take a 2.03.
- **An error in answer to a later block of a download is the response**, such as the 4.04 of a resource that went
  away. *Migration:* check `response.code` where you caught `BLOCKWISE_FAILED`.
- **A request whose own Block2 option names a later block gets that block alone** (RFC 7959 §2.4). *Migration:* leave
  the option out to get the whole body.
- **`CoapUri` refuses what no request can carry**: user information, percent-encodings that are not UTF-8, `.` or `..`
  hidden as `%2E`, and a host, segment or parameter of more than 255 bytes. `999.1.1.1` and `010.0.0.1` are names to
  it, not addresses. *Migration:* use the functions that end in `OrNull` for names that come from users.
- **`/.well-known/core` percent-encodes its targets.** *Migration:* read them with `CoapUri.resolve`, not as text.

Limits that are new or lower:

- **A client that is silent for ten minutes over TCP, TLS or WebSockets gets a Ping, and is dropped when it does not
  answer.** *Migration:* raise `ReliableTransportConfig.acceptedIdleTimeout` for clients that sleep.
- **At most 128 requests of one connection run at a time**, half of all. *Migration:* raise
  `CoapEndpointConfig.maxConcurrentRequestsPerConnection` where a proxy brings many clients on one connection.
- **A peer that takes no data is dropped after a minute**, or when it leaves 1024 Pongs or 2048 refusals unread.
  *Migration:* raise `ReliableTransportConfig.writeStallTimeout` for peers that always take less than about 17 KB/s.
- **`InMemoryContextRepository` keeps 20 000 contexts from EDHOC** and drops the one not used for longest, but never
  one with an observation. *Migration:* `add` the contexts of your configuration, which stay, or raise
  `maxEstablishedContexts`.

Interfaces that you implement:

- **`ClientMessageSecurity`, `ProtectedRequest` and `UnprotectedRequest` have more members, and no defaults for those
  that protect.** A wrapper that forgot `challenge` switched off OSCORE's freshness check without a word. *Migration:*
  let a wrapper pass them on, best with `by`; the KDoc of `ClientMessageSecurity`, "Implementing it", says what others
  return. Only `cacheScope` has a default: without it nothing is cached.
- **`CertificateValidator.validate` returns `Trusted(certificate)` or `Refused(reason, detail)`**, and
  `CertificateValidationException` is gone. *Migration:* return the answer instead of throwing, or use the new
  `X509PathValidator`.
- **A `SecurityContextRepository` must return the same `SecurityContext` as long as it is in force**, or observations
  end. *Migration:* keep the instances instead of deriving one for each `find`.
- **A `Connection` must not wait without a limit in `close()`, and `write` and `send` must end when they are
  cancelled.** A `ConnectionListener` returns null from `accept` only when it is closed. *Migration:* check your own
  transports.
- **Applications cannot create an `EndpointEvent` or `EdhocServerEvent`.** *Migration:* to test a listener, let a
  client talk to a server on the `InMemoryNetwork` of kcoap-testkit.

Names and parameters:

- **`ConnectionClosed`, `QBlockFallback` and `PartialBodyDropped` have `detail` instead of `reason`**: free text, some
  of it from a peer. Every `reason` is an enum now, that of `SessionEnded` too, which is new. *Migration:* read
  `detail`, and never use it as the label of a metric.
- **`TransmissionParameters.defaultLeisure` is gone**; nothing read it. *Migration:* leave it out.
- **`EdhocServer` and `KtorWebSocketListener` have new parameters before `loggerFactory`.** *Migration:* pass it by
  name.
- **Swift and Java see no default arguments**, so they pass the new parameters too, among them `custody` to `ping`,
  `bypassesCache` to `CoapRequest` and `keyOperations` to `CoseKey`. *Migration:* false, false and null are the
  defaults.

Certificates and keys:

- **EDHOC credentials are read strictly.** A CWT Claims Set with lengths in a longer form than needed, a repeated
  label or two keys is refused. *Migration:* encode it again, on both sides, since EDHOC hashes its bytes.
- **`key_ops` and `alg` of a key and `keyUsage` of a certificate are respected**: what does not allow signatures, or
  key agreement for static Diffie-Hellman, no longer authenticates. An `alg` has to be the one that EDHOC uses the key
  with (RFC 9052 §7.1), under its old or its new name, such as EdDSA or Ed25519 (RFC 9864); a key for static
  Diffie-Hellman has none. `CoseKey` keeps `key_ops`, which 0.1.0 dropped, so a credential that both sides build
  themselves can differ. *Migration:* name the right use, and exchange the credential's own bytes.
- **`EdhocSession.oscoreParameters` and `oscoreContext` refuse a `keyLength` below that of the cipher suite's AEAD** (RFC
  9528 Appendix A.1). *Migration:* leave it out, or agree on a longer one.
- **Certificates are read as strict DER**, pinned ones too, and `subjectCommonName` is null when there are several.
  *Migration:* issue a refused certificate again.
- **Keys are checked where they come in.** `CryptoBackend.importKeyPair` and `verify` refuse keys that cannot be
  valid, and `SecurityContext.derive` throws `UnsupportedAlgorithmException` for an AEAD that the platform lacks.
  *Migration:* catch the exceptions there.
- **`TrustedCredentials.resolve` throws `EdhocException` for a certificate that it cannot use.** *Migration:* catch
  that instead of `CertificateFormatException`.
- **`CborMap.sortedDeterministically()` also sorts the maps inside.** *Migration:* make hashes and signatures of such
  a map again.

Sockets:

- **An unknown host fails with `CoapException.Reason.UNRESOLVED_HOST`** over TCP and TLS, also in `bind`. *Migration:*
  handle it where you handled `CONNECTION_CLOSED`.
- **`KtorUdpTransport.send` refuses host names.** *Migration:* use the new `DnsEndpointResolver`, or look names up
  first.
- **`KtorWebSocketConnection.receive()` throws when the connection was lost** and returns null only after an orderly
  end. *Migration:* catch ktor's `WebSocketException` if you use that class without a `CoapEndpoint`.
- **Closing a listener or connector leaves its connections open.** *Migration:* close them, or the endpoint, too.
- **On Linux native a transport bound to `::` serves IPv4 too**, whatever `net.ipv6.bindv6only` says. *Migration:*
  leave out a second one on `0.0.0.0` with the same port.
- **kcoap-transport-ktor brings kcoap-coap and no longer ktor-network-tls.** *Migration:* declare that one yourself if
  you use it, and catch `SSLException` instead of its `TLSException`.

### Added

- **`X509PathValidator`** checks a certificate chain up to a trust anchor that you name (RFC 5280 §6, in the profile
  of RFC 7925 §4.4), and that the certificate is the expected peer's (`ExpectedIdentity`). ECDSA with P-256 and P-384,
  Ed25519, and ML-DSA where the backend has it. **No revocation, no RSA**, and what it does not know, such as name
  constraints, it refuses. `X509Certificate` exposes serial number, validity, names and uses, and
  `TrustedCredentials(certificateChains = ...)` finds chains by `x5t`.
- **A `coaps+tcp` server on the JVM and Android**: `KtorTlsListener`, with optional or required client certificates
  that access policies see as `peerIdentity`; clients send theirs with `TlsClientConfig.identity`. Certificates only,
  no pre-shared or raw public keys. Tested on JDKs and on Android's provider Conscrypt built for a JVM, not on an
  Android device ([platforms](docs/platforms.md#tls-support-per-runtime)).
- **Resources that ask for fresh requests** ([guide](docs/guide-client-server.md#fresh-requests), RFC 9175 §2.3). With
  `freshness = RequestFreshness(within = 30.seconds)` a request that came late does not reach the handler.
  `CoapClient` does its part by itself. It needs OSCORE or TLS, and is off by default.
- **A response cache in the client** ([guide](docs/guide-client-server.md#caching-responses), RFC 7252 §5.6):
  `responseCache = ResponseCacheConfig()` in `CoapClientConfig`. Each security context has its own responses. Off by
  default; call `CoapClient.clearCache()` when a user signs out.
- **OSCORE messages that a proxy cut into blocks are put together before they are decrypted** (Outer Block options, RFC
  8613 §4.1.3.4.2), by servers and clients, and so is the EDHOC + OSCORE request. Every block failed on its own before.
  `CoapEndpointConfig.maxUnfragmentedSize`, 65 535 bytes by default, bounds one message, and what kcoap protects in one
  piece.
- **A client chooses a connection identifier for EDHOC that no other session or context of its own has** (RFC 9668
  §4.1.1). `EdhocClientHandshake.over` asks the client's `PeerSecurity` for one; without a `PeerSecurity`, give all
  handshakes the same `ClientContexts`. An `install` for the same server frees the identifier of the old context.
- **`OneContextPerCredential`**, a listener for `EdhocServer`, removes a client's old context, and with it its
  observations, when the client runs EDHOC again. Only where each device has a credential of its own.
- **`CoapServer.recheckObservations()`** ends the observations of clients that lost their right at once, not only at
  the next notification.
- **`DnsEndpointResolver`** looks up the host names of `coap://` URIs. The default resolver still refuses them, so
  nothing asks DNS unless you choose to.
- **[A guide for running a server](docs/operating.md)**: what each limit protects, which log lines and metrics to
  alert on, an adapter for Micrometer, restarts with OSCORE keys, proxies and NAT, rotating and revoking keys.
- **Build provenance**: `gh attestation verify` shows which commit and workflow built an artifact on Maven Central,
  from this release on ([releasing](docs/releasing.md#build-provenance)).
- **For the client**: `CoapUri.resolve` for links, `bypassesCache` in a request, `RequestContext.etagOf` for handlers
  without a version of their own.
- **For CBOR and COSE**: `CborStrictness` and `maxItems` for `CborReader` and `Cbor.decode`,
  `CborMap.hasDuplicateKeys()`, `CoseKey.keyOperations` and `permitsAlgorithm`, and the claims `issuer`, `audience`, `expirationTime`,
  `notBefore` and `issuedAt` of a `CwtClaimsSet`. kcoap does **not** check the times of a claims set; the KDoc shows
  how to.
- **Independent peers for EDHOC over CoAP**: CI runs the EDHOC + OSCORE request (RFC 9668) in both roles against
  Eclipse Californium, with cipher suites 0 to 3, and aiocoap. 0.1.0 had tested it against itself only. libcoap and
  aiocoap also run over a path that loses, repeats and reorders datagrams ([interop](interop/README.md)).
- **For authors of a crypto backend**: `HostileInputConformanceTest` in kcoap-crypto-testsuite, with 125 cases of
  Project Wycheproof.

### Changed

- **Rejected input from a peer is logged at DEBUG**, for OSCORE and EDHOC too, since anybody can send it. ERROR lines
  name the step and the peer. *Migration:* let alerts count events instead of log lines ([what to
  watch](docs/operating.md)).
- **An error about malformed input says less to the peer**: "Malformed message_1", with the reason in the exception
  only.
- **The ETags that the server makes itself differ after a restart and between replicas.** *Migration:* set your own,
  such as a version, where downloads have to go on.
- **`close()` of a TCP connection may take up to a second**, when the peer does not close its side.
- **A name lookup never blocks the caller's thread**, and on the JVM every address of a host is tried.
- **The minified bundle of a small browser client** has grown from 1 149 569 to 1 257 021 bytes (339 107 with gzip).

### Fixed

CoAP:

- **Requests at the same time to one resource get their own answers when these take several blocks**, with POST, PUT,
  PATCH, iPATCH and FETCH. All but one failed, or got blocks of another one's answer. Such requests carry a
  Request-Tag, about 4 bytes; a request that runs alone does not. Several GETs of a resource that changes with every
  read all come to an end.
- **A FETCH never gets the answer to another query.** Two with different bodies shared an observation.
- **Uploads in blocks work with If-None-Match and No-Response**, and a server answers 4.08 when a block comes again
  with other bytes.
- **An upload in blocks reaches a handler that asks for an Echo value itself**: all blocks go again with the value. The
  client repeated only the last one and got 4.08.
- **Downloads and observations go on when the resource changes meanwhile**, and an observation outlives a large
  notification that cannot be downloaded.
- **Block-wise bodies with a wrong or missing block are refused.** They were returned shifted or without their start.
- **No notification comes late**: a client that registers again or leaves while one is prepared does not get it
  afterwards. Before, it could keep an older state than the server's (RFC 7641 §4.5).
- **Clients that leave are forgotten**, also when they leave before the first response, and so are connections of
  clients that vanished. A resource that is removed leaves no observer behind.
- **`CoapClient` calls fail with a `CoapException` whatever a server sends**, and elective options of a bad length are
  ignored (RFC 7252 §5.4.3).
- **A handler, policy or security layer whose own `withTimeout` expires has failed.** It counted as cancelled, so the
  client got no answer and the log said nothing. *Migration:* catch `TimeoutCancellationException` to answer something
  else than 5.00.
- **On `js` and `wasmJs` an error of JavaScript itself is a failure like any other**, not one that gets past kcoap.
- **A failure on one message no longer harms others**: one response that could not be protected closed a whole
  connection, or the UDP endpoint.
- **A listener goes on after a failed `accept`**, for example when the process had no file descriptor left.
- **Two busy peers on one connection no longer stop reading each other**, and a slow link is not taken for a dead one,
  down to about 17 KB/s.
- **A request names the address of its URI when a resolver sends it to another one**, in Uri-Host and Uri-Port, over
  UDP and TCP. Not yet over WebSockets.
- **With Q-Block on**, a client falls back when the server acknowledges a request before it rejects Q-Block, and a
  server notifies observers that asked for one block.
- **`CoapUri.parse` keeps emoji** next to a percent-encoding, and does not read `coap://h:80x/` as port 80.
- **With several log sinks, one that throws no longer keeps the record from the others.**

OSCORE and EDHOC:

- **The EDHOC + OSCORE request (RFC 9668) no longer loses the handshake** when the first request is lost, cancelled or
  too large. *Migration:* make the first request a short, Confirmable one, since the others wait for its answer. That
  wait does not count towards `requestTimeout`, so put a `withTimeout` around a call that must end in time.
- **With Q-Block on, the first request after an EDHOC handshake can have a large body.** The handshake was lost, or the
  upload refused, since blocks got to the server before the last EDHOC message. It costs one round trip.
- **OSCORE works with bodies of 64 KiB and more** where the Max-Message-Size allows them.
- **The client tells the server when message_2 or message_4 fails.** The server kept the session for 93 seconds, and
  refused the client after eight failures.
- **Several credentials with one `kid` are all tried**, also when one of them has a key that is off its curve.

Sockets:

- **The last message before a close of a TCP connection arrives.** When something from the peer was still unread, the
  system reset the connection. In a test with 200 kB just written, 6 to 11 % of closes on the JVM lost some of them.
  WebSocket clients on the JVM and Android lost their last message in another way.
- **A TCP connection that the peer reset is a failure on the JVM and Android**, not an orderly end.
- **On Linux native and Apple a `KtorTcpListener` can bind its port again right after a restart**, and small messages
  are sent at once.
- **IPv6 link-local peers can be reached.** They are reported with their interface, `fe80::1%eth0`. *Migration:* code
  that stores such an endpoint sees the zone.
- **A WebSocket that ends says why**, and `connect` fails at once when its `HttpClient` is closed.
- **A TLS handshake that stalls fails after 10 seconds** (`TlsClientConfig.handshakeTimeout`).

### Building kcoap

Only for those who build kcoap themselves ([CONTRIBUTING.md](CONTRIBUTING.md)): `scripts/lint` checks the style,
`koverVerify` a floor for the coverage of each module, `scripts/check-status` that the documents agree, and
`scripts/test interop` fails when a cross-test did not run. A fuzzer runs real clients and servers in virtual time,
and soaks against libcoap run every night. A release that failed half way can be run again.

## 0.1.0 - 2026-11-06

**Do not use this version** (see *Security* above).

The first release. kcoap implements CoAP, OSCORE and EDHOC once, in common Kotlin, for the JVM, Android, iOS,
Apple-silicon Macs, Linux x64, browsers and Node.js. Of the 125 requirements in
[docs/checklist.md](docs/checklist.md), 27 were Done (met and verified), 60 Partial, 32 To do and 6 Deferred.

- **CoAP** (9 of 30 Done, 11 Partial): RFC 7252 over UDP and RFC 8323 over TCP and WebSockets, client and server;
  the link format (RFC 6690), Observe (RFC 7641), Block-wise (RFC 7959), Q-Block (RFC 9177, off by default), FETCH,
  PATCH and iPATCH (RFC 8132), No-Response (RFC 7967), Echo and Request-Tag (RFC 9175), Too Many Requests (RFC 8516).
- **OSCORE**, RFC 8613 (7 of 17 Done, 5 Partial): every Appendix C vector byte for byte, the replay window, Observe,
  Appendix B.1.1 and B.1.2. It fails closed: by default a server with OSCORE refuses unprotected requests.
- **EDHOC**, RFC 9528 (5 of 12 Done, 3 Partial): methods 0–3 in both roles, suites 0–6 and 24, EAD, the exporter,
  key update; both RFC 9529 traces byte for byte. `js` and `wasmJs` have no ChaCha20-Poly1305, so suites 4 and 5
  are never offered there ([suites per target](docs/platforms.md#algorithms-and-edhoc-suites-per-target)).
  **Post-quantum EDHOC**: the KEM-based exchange of draft-ietf-lake-pqsuites-02 §3 as libedhoc's private suite -24
  (ML-KEM-512, ML-DSA-44), with `kcoap-crypto-bc`, JVM and Android only.
- **EDHOC over CoAP into OSCORE** (0 of 12 Done, 8 Partial): the forward flow of RFC 9528 Appendix A.2.1 and the
  combined request of RFC 9668, whose Figure 4 it reproduces byte for byte.

**Where it runs.** A consuming build needs Kotlin 2.3 or newer, and the jvm artifacts need Java 17 or newer
([docs/platforms.md](docs/platforms.md#targets-and-minimum-versions)); Android uses them from API level 26. CI runs
the same common tests on the JVM, on `linuxX64`, on `js` and `wasmJs` under Node.js, on `macosArm64` and on the iOS
simulator, and a Swift smoke test; Apple results come from CI only, and nothing has run on an iPhone yet. CI builds
an Android sample app at minSdk 26 with R8 and lint; nothing has run on an emulator or a device yet. Browsers and
Node.js use WebSockets only (`coap+ws`, `coaps+ws`), through a proxy to the devices; CI runs the WebSocket client's
tests and a sample page's bundle in headless Chrome.

**Interop**, in both roles ([interop/README.md](interop/README.md)): 84 tests against libcoap 4.3.5b over UDP, TCP,
WebSockets and TLS, Q-Block included (over TLS kcoap is the client only); 10 with OSCORE against libcoap; 11 against
libedhoc, suites 0, 2, 4 and 24 with methods 0–3, and suite -24 with method 0; 10 through libcoap's forward-proxy
from WebSockets to UDP, with kcoap at both ends. The interop job skips, rather than fails, a test whose Docker image
did not build ([checklist](docs/checklist.md) testing-cicd-5), and the OSCORE test spec of libcoap's
`oscore_testcases.sh` has not run yet.

**Add it** from Maven Central through `kcoap-bom`, which gives every kcoap module one version;
[docs/getting-started.md](docs/getting-started.md) says which modules each use case needs. The
[release key](docs/releasing.md#the-release-signing-key) `58337699D9CB8E6F5EB1BDFB4A7E491069FAEAB3` signs every
artifact.

```kotlin
// build.gradle.kts of a JVM or Android project; Kotlin Multiplatform: docs/getting-started.md
implementation(platform("dev.kcoap:kcoap-bom:0.1.0"))
implementation("dev.kcoap:kcoap-edhoc-oscore")   // EDHOC and OSCORE over CoAP; brings the CoAP stack
implementation("dev.kcoap:kcoap-crypto-default") // the platform's cryptography
implementation("dev.kcoap:kcoap-transport-ktor") // UDP and TCP sockets
```

**Not in 0.1.0** (the [checklist](docs/checklist.md) names every other gap; its
[biggest gaps](docs/checklist.md#biggest-gaps) put them in order):

- No DTLS, so no `coaps://` and no RawPublicKey mode, which RFC 7252 makes mandatory; a `coaps` request fails before
  anything is sent. DTLS comes last; until then OSCORE and EDHOC protect `coap` end to end.
- No durable state ships. OSCORE with a pre-shared Master Secret needs a `SequenceNumberStore` of the application's
  own ([recipes per runtime](kcoap-oscore/README.md#writing-a-durable-store)), and an `EdhocServer` needs a bounded
  `MutableSecurityContextRepository`, since `InMemoryContextRepository` never evicts. Replay windows and pending
  EDHOC sessions are not persisted.
- TLS only as a client, and with certificates for the server only (no client certificates, PSK or RPK):
  `coaps+tcp` on the JVM (TLS 1.2, no ALPN, no extended master secret or renegotiation indication); `coaps+ws` by
  default on Apple, `js` and `wasmJs`, and on the JVM and Android only through an `HttpClient` that the application
  passes and whose engine checks host names. No TLS server of its own: servers terminate TLS at a reverse proxy.
- CoAP: no caching, proxying or multicast. OSCORE: no Appendix B.2, no Outer Block-wise, no protected signaling over
  TCP and WebSockets, no OSCORE over HTTP, and after sequence-number exhaustion responses still reuse the request's
  nonce (RFC 8613 §7.2.1).
- CBOR and COSE decoding is not strict: non-shortest heads, duplicate or unsorted map keys and inconsistent COSE keys
  are accepted.
- EDHOC: no suite 25, no CWT or C509 credentials, no X.509 path validator (pin certificates or supply one), no
  reverse flow, no fallback from the combined request to the sequential flow, no EDHOC error from the client when
  message_2 or message_4 fails; EDHOC_KeyUpdate does not yet rekey OSCORE; behind a forward-proxy `EdhocServer` sees
  every client as one peer, so one client can take all 8 places for pending sessions. No independent peer yet for
  EDHOC over CoAP or for suites 1, 3, 5 and 6.
- Swift: no XCFramework or SwiftPM package (an app exports kcoap's types from its own Kotlin framework), no Flow
  bridge; `Duration` and `CoapCode` reach Swift as raw values; no minimum iOS version yet. No JS facade or npm
  package.
- No native artifacts for `linuxArm64`, Windows or Intel Macs (`macosX64`, `iosX64`).

**0.x: a minor release may break the API**; the "Changed (breaking)" section of each entry lists every breaking
change with a migration note ([docs/versioning.md](docs/versioning.md)). What changed between the development snapshots
before it is in [this file at the tag](https://github.com/adihack/kcoap/blob/v0.1.0/CHANGELOG.md).
