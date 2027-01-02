# Changelog

All notable changes to kcoap. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/). Before 1.0, a minor version may break the
API; every breaking change is listed here with a migration note.

## Unreleased

### Fixed

- **The answer to an upload is no longer lost to the notifications it causes.** When a client, or a proxy, observed one
  resource with 16 or more different requests, and both its notifications and the answer to a PUT or POST took several
  blocks, a server that had no room left dropped the answer for the notifications: the client got 4.08, or 5.02 through
  a proxy, also when it tried again. Now a client loses first what it can ask for again.

## 0.2.0-rc2 - 2027-01-02

**This is the second release candidate of 0.2.0**, for trying kcoap in real applications. Like the first it is on GitHub
Packages only, not on Maven Central ([how to add it](docs/getting-started.md#add-kcoap-to-a-build)). New since 0.2.0-rc1:

- Private keys can stay in a key store: the Android KeyStore, Apple's Secure Enclave or Keychain, a PKCS#11 token, or
  WebCrypto. The new module is `kcoap-crypto-keystore`. It has not been tried on real hardware.
- Files that are too large to hold in memory go up and down in pieces, to any number of devices at once.
- Observations over UDP notice by themselves that the server restarted. An application can go on after a change of the
  network or, on iOS, after it was suspended.
- A link of your own, such as BLE, can say that one device is gone, and one endpoint can serve several links.
- EDHOC with P-256 works in Safari. 0.2.0-rc1 had only suites 0 and 1 there.
- kcoap's tests also run in Safari and, on the JVM, on Windows.

**Upgrading from 0.2.0-rc1:** raise the version of `kcoap-bom` and compile again, also libraries of your own that use
kcoap. An observation can now fail where it used to stay silent, and two types of the datagram transports changed:
*Changed* has the migration notes.

**Do not use 0.1.0**, the version on Maven Central. The entry of
[0.2.0-rc1](CHANGELOG.md#020-rc1---2026-12-31) lists more than 40 weaknesses in it, everything else that is new since
then, and what is still missing.

### Added

- **`CoapClient.observeWithRetry`** observes for as long as somebody collects: after a failure that may pass it pauses,
  gets new keys if you give it `renewKeys`, and begins again. It replaces the recipe `keepObserving` of the
  [guide](docs/guide-client-server.md#observing-for-good).
- **`CoapEndpoint.networkChanged()`** is for an application to call when the device joined another network or the
  application is back in the foreground. Observations over UDP register again at once, and each connection is checked
  with a Ping.
- **`ReopeningTransport`** opens another UDP socket when the one it has fails, as on iOS after an application was
  suspended, and the endpoint goes on. Without it the endpoint ends, as before. To the peer the client has another
  address then, so a request that was under way may be carried out twice, unless OSCORE protects it.
- **`X509Certificate.subjectAttribute(oid)` and `issuerAttribute(oid)`** read an attribute of a name by its object
  identifier, for devices whose identity is neither in the commonName nor in the subjectAltName.
- **`CoapRequest.avoidsQBlock`** sends a request with Block1 and Block2 where Q-Block is on.
- **Private keys that stay in a key store**: the new module [`kcoap-crypto-keystore`](kcoap-crypto-keystore/README.md) lets
  EDHOC authenticate with a key in the Android KeyStore, a PKCS#11 token, Apple's Secure Enclave or Keychain, or with a
  WebCrypto key that no script can read, and takes stores of your own. Not tried on hardware yet
  ([ADR 0031](docs/adr/0031-keys-in-key-stores.md)).
- **Links of your own.** A datagram transport can say of any peer that it is gone, not only of a DTLS session
  (`DatagramEvent.SessionEnded`), and how large a packet each peer takes (`DatagramTransport.maxDatagramSize(to)`).
  `CombinedTransport` makes one endpoint of several links, for example UDP and BLE.
  `EdhocServer.forgetPendingSessions(peer)` drops the handshakes of a peer that is gone. The
  [guide](docs/guide-client-server.md#over-a-link-of-your-own) has an example.
- **Bodies in pieces**, for files too large to hold in memory, with Block-wise transfer and Q-Block and also under OSCORE.
  To send, `CoapClient.put`, `post` and `request` and `CoapResponse.content` take a `BodySource`, which serves any number
  of peers at once. To receive there are `CoapClient.download` and, in a server, `putStreamed`, `postStreamed` and
  `CoapResource.handleStreamed`. The [guide](docs/guide-client-server.md#large-files) has an example, and
  [ADR 0032](docs/adr/0032-bodies-in-pieces.md) the reasons.

### Changed

- **An observation over UDP registers again when its state is older than its Max-Age** (RFC 7641 §3.3.1), 60 seconds
  unless the server says otherwise, and not more than once a minute. Until now it stayed open and silent for ever after
  a restart of the server. An answer that says nothing new is not emitted. *Migration:* a flow of `observe` can now fail
  with `TRANSMISSION_TIMEOUT`, `RESPONSE_TIMEOUT` or `UNVERIFIED_RESPONSE` where it was silent: handle that, or use
  `observeWithRetry`. Resources that change rarely should have a long Max-Age, which saves their clients requests.
  `CoapClientConfig { renewObservations = false }` brings the old behavior back. Observations with Q-Block do not do
  this yet ([ADR 0030](docs/adr/0030-observations-that-recover.md)).
- **`DatagramEvent` has one more case**, `LocalAddressChanged`, for a transport that replaced its socket. *Migration:* an
  exhaustive `when` over it needs a branch.
- **`DatagramEvent.SessionEnded.endpoint` and `SessionEndedException.endpoint` are an `Endpoint`**, no longer an
  `Endpoint.Secure`. *Migration:* code that reads the session of it has to ask for `Endpoint.Secure` first.
- **The constructors of `CoapRequest` and `SoftwarePrivateKey` have one more parameter**, which has a default.
  *Migration:* none in the source, but a library that was compiled against 0.2.0-rc1 has to be compiled again.

### Fixed

- **EDHOC's messages went out with a Q-Block2 option** from a client with `QBlockMode.ASSUME_SUPPORTED`, which a server
  without Q-Block refuses, and after a probe with `QBlockMode.PROBE`. They go with Block1 and Block2 now.
- **P-256 and P-384 did not work in Safari**, and so neither did EDHOC suites 2, 3, 6 and 24. Safari wants the public half
  with a private key. `SoftwarePrivateKey` has a `publicKey` for it, which generated and imported keys bring along. Give
  it to a key that you make yourself.
- **On Windows a connection to a peer that stopped reading was not reset** when it closed: the system kept what was queued
  and went on trying to send it. kcoap's tests run on Windows and in Safari now.

## 0.2.0-rc1 - 2026-12-31

**This is the release candidate of 0.2.0**, to try kcoap in real applications. It is complete and went through the same
tests as any release, but it is on GitHub Packages only, not on Maven Central
([how to add it](docs/getting-started.md#add-kcoap-to-a-build)). What these applications show decides what changes before
0.2.0.

**Highlights.** kcoap is a Kotlin library for CoAP, the web protocol for small devices and weak networks. OSCORE
protects the messages end to end, and EDHOC agrees on the keys. Clients and servers run on the JVM, Android, iOS, macOS
and Linux, and clients also in browsers and on Node.js, through a proxy. New since 0.1.0:

- Clients and servers have limits for peers that are hostile, slow or broken, and report when one is reached.
- `coaps+tcp`, CoAP over TLS, has a server on the JVM and Android. EDHOC can validate X.509 certificate chains.
- A server can trust the issuer of its devices' tokens (CWT) in EDHOC, instead of a list of their keys.
- Post-quantum EDHOC runs on every target, with the new module `kcoap-crypto-pq`. Nobody outside has audited it.
- Linux on 64-bit ARM is a target.
- A client that loses its rights gets no more notifications, and a resource can insist on fresh requests.
- OSCORE with a pre-shared key works after a restart without stored state.
- A server can be a CoAP proxy, and a client can use one: a page in a browser reaches a device that speaks UDP.
- The client can cache responses, and a [guide](docs/operating.md) tells how to run a server.
- EDHOC over CoAP is tested against Eclipse Californium and aiocoap, as CoAP and OSCORE are against libcoap.
- kcoap's tests also run on emulators of Android 8.0, 10, 13 and 16, and in Chrome and Firefox.

**Do not use 0.1.0.** *Security* lists more than 40 weaknesses in it. With some, anybody who reaches a server can stop
it; with others, somebody on the path gets past the protection that you switched on. 0.2.0-rc1 closes them, but for
what is marked *Not fixed*.

**What is still missing:** DTLS, so no `coaps://` (OSCORE and EDHOC protect `coap://`); `coaps+tcp` on Linux native
and Apple; a `coaps+ws` server without a proxy in front; revocation checks and RSA for certificates; multicast; CoAP
proxies that cache or speak HTTP, and reverse proxies; OSCORE over HTTP; and the reverse message flow of EDHOC. kcoap
has run on Android emulators and the iOS simulator, but not on a physical phone, and nobody outside the project has
audited it. The [README](README.md#protocol-support) has the state of each protocol, the
[checklist](docs/checklist.md) every open point.

**Upgrading:** the API and some defaults change; every change has a migration note. Update servers before clients: a
0.1.0 server answers 4.08 when a newer client uploads a body in blocks with If-None-Match.

The reasons behind most entries are in the [long version of this
file](https://github.com/adihack/kcoap/blob/254dde0fa8a1cee63d441c64a0a17f4b9ac5de01/CHANGELOG.md) of 2026-12-25.

### Security

Every entry is a weakness of 0.1.0, on every target unless it names some. The module that had it is in the heading,
unless the entry names another. Update all modules together, with the [BOM](kcoap-bom/README.md).

CoAP servers (kcoap-coap):

- **One client that did not read its responses could stop the server for everybody**, over TCP, TLS and WebSockets. Its
  requests kept all handlers busy, and the answers to its Pings filled the memory. Each connection has [limits of its
  own](#changed-breaking) now.
- **Clients that registered an observation and disconnected at once could keep others from observing**, over TCP, TLS
  and WebSockets: their observers stayed until the resource next changed and used up the limits.
- **Registrations from forged addresses could keep the clients of a server with message security from observing**, where
  one observable resource is open to all. They took all places for observers, or the 32 of one client, which then got
  its answer and never heard of a change. Clients that nothing verified have places of their own now. *Migration:* such
  a server can have twice the observers; lower `CoapServerConfig.maxObservers`, `maxObserversPerResource` and
  `maxObserversPerPeer` where that is too many.
- **One client, or a flood of blocks from forged addresses, could end the block-wise transfers of everybody else.** A
  client that has many now loses its own first. On a server with message security, clients that nothing verified, such
  as those of the EDHOC resource, have places of their own. *Migration:* the bodies of such a server can take twice the
  memory; lower `CoapServerConfig.maxConcurrentTransfers` or `maxRequestBodySize` where that is too much.
- **A flood of requests from forged addresses that ask for no response could keep the POSTs of everybody out** for four
  minutes, although the server refused each of them.
- **With Q-Block on, strangers could refuse the uploads of clients that message security had verified, and make a POST
  of theirs run twice**, where a resource is open to all. Clients that nothing verified have places of their own here,
  too. And over TCP, TLS and WebSockets one upload could take several times the memory that `maxRequestBodySize`
  allows. *Migration:* `QBlockServerConfig.maxPartialBodies` and `maxCachedBodies` count for each of the two groups;
  lower them where that is too much.
- **A UDP server whose clients use OSCORE stopped answering for minutes** when they sent more than about 150 requests a
  second. It remembered each for 247 seconds and dropped what came once it had no room; now each makes room after 45.
  *Migration:* a `ServerMessageSecurity` of your own must refuse a request that it verified before.
- **A request with an 8-byte No-Response option got no answer and wrote a stack trace to the log.**
- **A client that the access policy no longer permits went on receiving notifications.** The policy is now asked before
  each one, and the observation ends with a protected 4.03. *Migration:* keep a policy of your own quick.
- **A peer could fill the log with stack traces**, for example by announcing a Max-Message-Size that no answer fits.
  These lines are at DEBUG now. *Migration:* where an alert matched "Could not send" or "Could not answer", count
  `EndpointEvent.LimitReached`.
- **Any web page could use a WebSocket server through its visitor's browser**, also one on 127.0.0.1 or in a home
  network. `KtorWebSocketListener` now refuses pages of other origins. *Migration:* list in `allowedOrigins`
  the pages that come from elsewhere, and your own over `http` under a host name, and let a reverse proxy pass the
  browser's `Host` on ([web pages](docs/guide-client-server.md#web-pages)). (kcoap-transport-ktor-websocket-server)

CoAP clients (kcoap-coap):

- **`security = security` in `CoapClientConfig { }` sent plain CoAP** where the value was a property of your own class,
  since the name meant the option itself. `access` in a resource and `payloadDumps` in `LogConfig` had the same trap.
  The mistake no longer compiles. *Migration:* write `security = this@YourClass.security`, or give the value another
  name. (also kcoap-common)
- **The rest of a protected call could go out in plain CoAP**, and anybody could then answer it. That took a
  `PeerSecurity` or `OscoreClient` with `allowUnprotected = true`, and an application that removed the protection or
  the context while the blocks of an upload, a download or a large notification were under way. The path of an
  observation that ended later went out in clear, too. What began protected now fails with
  `CoapException.Reason.SECURITY`. (also kcoap-oscore and kcoap-edhoc-oscore)
- **After a new EDHOC handshake, `observe` could deliver what only the old security context may see**, such as an
  administrator's view to a guest, or nothing at all: it joined an observation of the old context that was still
  running. And the end of that observation went out in the new context, where the server ignores it, so over TCP and
  WebSockets it went on sending. Each context has observations of its own now, and they end in the context that began
  them. *Migration:* a `ClientMessageSecurity` of your own that changes contexts names each in `cacheScope`.
- **After a new EDHOC handshake, the rest of a large notification came in the new security context**, so those who had
  observed under the old one could get what only the new one may see. It is fetched in the context of the observation
  now, which fails where that cannot be used any more.
- **Blocks of two uploads to one resource could mix, under OSCORE too.** A block of a failed or cancelled upload that
  the network or somebody on the path had held back could end up in the next one, which the server then acknowledged.
  The client now marks the later upload with a Request-Tag (RFC 9175 §3.5).
- **A forged Reset made a client with Q-Block under OSCORE send a protected POST or PATCH twice**, and its handler ran
  twice. That takes `QBlockClientConfig.withMessageSecurity`, which is off by default. The request now fails with
  `RESET`. *Migration:* use `QBlockMode.PROBE` for servers that may not have Q-Block.
- **A proxy that terminates TLS could forge the answer to an OSCORE request** over `coaps+tcp` or `coaps+ws`, while the
  request was still being protected. On any transport a forged response could complete the end of a protected
  observation.
- **A server could keep a download going for ever** with empty blocks that announce more.
- **A server that ended every new connection at once made the client connect again and again**, without a pause and
  without an end, over TCP, TLS and WebSockets; `requestTimeout` did not count while it connected. The request now
  fails with `CONNECTION_CLOSED` and the reason that the server gave.
- **`.` and `..` in a URI went to the server as they were**, which may map a path onto files. `CoapUri` resolves them
  (RFC 3986 §5.2.4), and `OptionSet.Builder` refuses them. (kcoap-coap-message)

OSCORE (kcoap-oscore):

- **A client that kept the sequence numbers of several servers in one durable `SequenceNumberStore` could use nonces
  twice after a restart, which breaks the encryption.** That took two servers that gave it the same IDs, as those of
  kcoap's examples do: a store tells contexts apart by their IDs only, so one overwrote the number of the other. A
  context that was derived twice used nonces twice even without a restart. A context now fails when its store holds
  another value than its own. *Migration:* give each server a store of its own, such as a directory. Where two of them
  shared one, make new keys as well, since an empty store starts at zero and the number in the old one may be too low.
- **After a restart, a server with a durable `SequenceNumberStore` could run a request twice.** It asks the client to
  prove first that it is there (RFC 8613 Appendix B.1.2). A request that it had answered in that way, and that the
  client then sent again, could still run when somebody sent a recorded copy of it, if an earlier request brought the
  proof.
- **A client whose security context was removed or replaced went on receiving notifications**, protected with the old
  one, and the rest of a Q-Block body. Its observations and such a body end now, without a message to it ([revoking a
  client](docs/guide-client-server.md#revoking-a-client)). (also kcoap-coap)
- **A context that had used up its sequence numbers went on answering requests.** The server answers 4.01 now (RFC 8613
  §7.2.1).
- **A message that already had an OSCORE option was protected without it**, so the receiver took the ciphertext of
  another layer for a verified payload. It is refused with `OscoreError.ALREADY_PROTECTED`. *Migration:* a handler that
  copies the options of an upstream response leaves this one out.
- **A request with a key identifier (`kid`) of 9 bytes or more, from anybody, gave 5.00 and a stack trace in the log**,
  where a `SecurityContextRepository` of your own answers every `kid` with its one context. It gets 4.01 now.
- **The log showed the path of protected requests**, which OSCORE encrypts on the wire. (also kcoap-coap)

EDHOC, COSE and cryptography:

- **A few forged first messages a second locked every new client out of an EDHOC server over UDP**, and each cost it a
  key generation and a signature. Once half of `maxPendingSessions` is taken, a client now has to prove its address
  with an Echo option. *Migration:* clients without Echo, and 0.1.0 clients whose first message takes several blocks,
  fail while the server is that busy; an `addressVerificationThreshold` above `maxPendingSessions` turns the check
  off. (kcoap-edhoc-oscore)
- **An EDHOC request could allocate 160 times its size before the client was authenticated.** CBOR is now checked
  before it is built, and `EdhocServer` refuses bodies above `maxRequestBodySize`, 32 KiB by default. *Migration:*
  raise it for longer certificate chains. (kcoap-cbor, kcoap-edhoc, kcoap-edhoc-oscore)
- **Contexts of clients that ran EDHOC were kept without a bound**, and each request with an unknown `kid`, which
  anybody can send, searched all of them under a lock. (kcoap-oscore)
- **Ambiguous keys were accepted**: an `alg` cut to 32 bits or dropped, and maps with one label twice (RFC 9052 §9).
  So were keys whose `key_ops`, `alg` or certificate allows no such use. (kcoap-cose, kcoap-edhoc)
- **A `CertificateValidator` trusted every chain for which it threw no exception**, so a check whose result nobody
  looked at let everybody in. It has to answer with the certificate it trusts now. (kcoap-crypto, kcoap-edhoc)
- **Derived keys stayed in memory after their last use.** They are wiped now, after a failure too, and those of an
  EDHOC session when the handshake is over; a `SecurityContext` no longer keeps the Master Secret. *Migration:* for keys
  from `exporter` or `keyUpdate` later on, pass `keepsSessionKeys = true` to `EdhocClientHandshake` or `EdhocServer`,
  and call `destroy()` on the session yourself, as on one from `EdhocInitiator` or `EdhocResponder`. For keys that you
  bring, call the new `SecurityContextParameters.destroy()` after `derive`. (kcoap-crypto, kcoap-edhoc,
  kcoap-edhoc-oscore, kcoap-oscore)
- **On ARM processors a private key could be read as zeros**, a key that everybody knows, when one thread destroyed it
  while another was using it. Phones, Macs and most small computers have such processors. A copy of the key is whole
  now, or there is none. (kcoap-crypto)
- **On the JVM and Android a missing algorithm looked like a forgery.** Valid messages were refused where the platform
  has no ChaCha20-Poly1305 or Ed25519, as on old Android versions. (kcoap-crypto-default)
- **`CryptoBackend.keyAgreement` accepted X25519 and X448 keys of low order**, which give a shared secret of zeros, and
  points off the P-256 and P-384 curves. EDHOC had a check of its own. (kcoap-crypto-default)
- **An EDHOC credential could have an Ed25519 key of low order**, under which signatures verify that anybody can write,
  so whoever copied the credential could use it. No key generation makes such keys. They are refused now. (kcoap-edhoc)
- **An EDHOC client that trusted its own credential could take itself for the server**, when somebody sent its messages
  back to it (RFC 9528 §9.2). It refuses a server that has the key of one of its own credentials. *Migration:* give each
  side a credential of its own, also in tests. (kcoap-edhoc)

Sockets and WebSockets (kcoap-transport-ktor):

- **On Linux native and Apple one empty datagram, from anybody, ended a CoAP endpoint.**
- **On Linux native and Apple about a thousand connections, from one client, ended the process of a TCP server**, or
  stopped its listener for good where the process may open no more files. `ReliableTransportConfig.maxConnections` is
  900 now, on every target, and what is beyond is refused. *Migration:* raise it on the JVM for more clients. **Not
  fixed** for HTTP connections to a native WebSocket server that never become a WebSocket: [put a proxy in
  front](docs/platforms.md#udp-and-tcp-sockets-per-target). (also kcoap-coap)
- **On Linux native and Apple a server bound to `::1` listened on every interface**, and datagrams and connections to
  an IPv6 host went to the local one. *Migration:* bind to `::` if other hosts are to reach it. **[Not fixed for
  WebSockets.](docs/platforms.md#udp-and-tcp-sockets-per-target)** (also kcoap-transport-ktor-websocket-server)
- **Hosts such as `010.0.0.1`, `127.1` or `0x7f.1` led to another address than the one they seem to name** (RFC 3986
  §7.4). They are refused. *Migration:* write IPv4 addresses as four decimal numbers.
- **A WebSocket peer could fill the memory** with frames that nobody read, or with the header of one frame that
  announced 2 GiB. *Migration:* [give limits](kcoap-transport-ktor-websocket/README.md#limits-for-a-client-of-your-own)
  to a ktor server or `HttpClient` of your own. (kcoap-transport-ktor-websocket,
  kcoap-transport-ktor-websocket-server)
- **A WebSocket client that the listener turned away could keep its connection for as long as it liked**, and
  `maxConnections` did not count it. That was one that came without TLS to a listener for `coaps+ws`, or after the
  listener was closed. It is dropped after a second now. (kcoap-transport-ktor-websocket-server)
- **A WebSocket client that never reads holds a socket on ktor's CIO server engine. Not fixed:** kcoap drops the client,
  but CIO keeps the socket, outside `maxConnections`. *Migration:* put a reverse proxy with a send timeout in front of
  a `coap+ws` server that strangers reach. (kcoap-transport-ktor-websocket-server)

TLS for `coaps+tcp`, JVM and Android (kcoap-transport-ktor):

- **Clients had only TLS 1.2, without the extended master secret and the renegotiation indication** that RFC 9325 §3.5
  requires. They run on the platform's TLS now, with TLS 1.3 where it has that. *Migration:* a server that offers only
  what your JDK disables is refused.
- **A connection that somebody on the path cut looked like one that the server had ended.** It fails with an
  `SSLException` now, the cause of a request's `CONNECTION_CLOSED`.
- **A `CertificatePinner` of your own could see certificates that the server had made itself**, next to its valid one.
  The chain now ends at a trust anchor. `CertificatePinner.publicKeySha256` was not affected.

Linux native (kcoap-crypto-default):

- **Signing with ES384 has a small timing leak in OpenSSL, CVE-2026-54872. Not fixed:** no release of cryptography-kotlin
  has the fixed OpenSSL 3.6.5 yet. *Migration:* sign with a P-256 or Ed25519 key if somebody could time the signatures
  very exactly ([what it is](SECURITY.md#not-fixed-es384-signatures-on-linux-native)).

Every library that ships with kcoap is checked for known vulnerabilities each day now.
[SECURITY.md](SECURITY.md#vulnerabilities-in-the-libraries-kcoap-uses) says what that means for the 61 in the OpenSSL
that comes with it on Linux native, and how to replace that.

### Changed (breaking)

Compile everything that uses kcoap again: many constructors and functions have new parameters. Keep an `else` in every
`when` over an enum or event of kcoap; `EndpointEvent.LimitReached.Limit`, `EndpointEvent.SecurityRejected.Reason`,
`EndpointEvent.ObserverRemoved.Reason` and `OscoreError` have new constants.

What a project needs:

- **Kotlin 2.4 or newer for the JVM and Android, and Kotlin 2.5 for iOS, macOS, Linux, js and wasmJs.** 0.1.0 needed
  2.3. kcoap builds with Kotlin 2.5 now. *Migration:* update Kotlin first. An older one stops with "compiled with an
  incompatible version of Kotlin" or "Unsupported Kotlin Archive (.kar) used".
- **The artifacts of single targets are gone, but for the JVM's**, such as `kcoap-coap-linuxx64` and
  `kcoap-coap-iosarm64`. Each module has one archive for all of them ([ADR 0024](docs/adr/0024-kotlin-archives.md)).
  *Migration:* name the module, `dev.kcoap:kcoap-coap`, as Gradle builds usually do. Maven builds keep
  `kcoap-coap-jvm`.

Requests and resources:

- **`requestTimeout` also covers opening the connection and sending the request.** *Migration:* raise a short one.
- **An observation ends with 4.06 when a notification has another Content-Format than the first response** (RFC 7641
  §4.2). *Migration:* answer an observed request in one format always, and report a problem with an error response.
- **An ETag that a handler sets has to change whenever the representation does.** A request that names the current one
  now gets 2.03 without the body. *Migration:* leave the ETag out where you cannot promise that, and expect a 2.03 if
  you put ETags into requests yourself.
- **An error in answer to a later block of a download is the response**, such as the 4.04 of a resource that went
  away. *Migration:* check `response.code` where you caught `BLOCKWISE_FAILED`.
- **A request whose own Block2 option names a later block gets that block alone** (RFC 7959 §2.4). *Migration:* leave
  the option out to get the whole body.
- **A FETCH, and the body of a PATCH or iPATCH, needs a Content-Format** (RFC 8132 §2.3.1, §3). `fetch`, `patch` and
  `ipatch` of `CoapClient` take body and format as required parameters, `CoapRequest` cannot be built without, and a
  server answers such a body with 4.15. *Migration:* name the format, in the clients that still run 0.1.0 before you
  update their server.
- **`request` and `observe` refuse a No-Response option that suppresses every response**, with
  `IllegalArgumentException`: where the server did as asked, the call timed out. *Migration:* use the new
  `CoapClient.send`.
- **`PeerSecurity` no longer takes the protection of a proxy for the servers behind it.** A request in which the
  application wrote Proxy-Scheme or Proxy-Uri itself fails with `Reason.SECURITY`, with `allowUnprotected` too.
  *Migration:* set the new `CoapClientConfig.proxy` instead of the options, and install the protection with the URI of
  the server.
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
  that protect.** A wrapper that forgot `challenge` switched off OSCORE's freshness check without a word. And
  `protectRequest` has a third parameter, `maxMessageSize`. *Migration:* let a wrapper pass them on, best with `by`; the
  KDoc of `ClientMessageSecurity` says what others return.
- **`CertificateValidator.validate` returns `Trusted(certificate)` or `Refused(reason, detail)`**, and
  `CertificateValidationException` is gone. *Migration:* return the answer instead of throwing, or use the new
  `X509PathValidator`.
- **A `SecurityContextRepository` must return the same `SecurityContext` as long as it is in force**, or observations
  end. *Migration:* keep the instances instead of deriving one for each `find`.
- **`SequenceNumberStore.load` must return exactly the value that was stored last**, or the context stops. *Migration:*
  leave out a margin that you add; every number in use is below the value.
- **A `Connection` must not wait without a limit in `close()`, and `write` and `send` must end when they are
  cancelled.** A `ConnectionListener` returns null from `accept` only when it is closed. *Migration:* check your own
  transports.
- **Applications cannot create an `EndpointEvent` or `EdhocServerEvent`.** *Migration:* to test a listener, let a
  client talk to a server on the `InMemoryNetwork` of kcoap-testkit.

Names and parameters:

- **`ConnectionClosed`, `QBlockFallback` and `PartialBodyDropped` have `detail` instead of `reason`**, free text that
  may come from a peer. Every `reason` is an enum now, that of `SessionEnded` too, which is new. *Migration:* read
  `detail`, and never use it as the label of a metric.
- **`TransmissionParameters.defaultLeisure` is gone**; nothing read it. *Migration:* leave it out.
- **The optional parameters of `EdhocServer` have a new order, and `KtorWebSocketListener` has new ones before
  `loggerFactory`.** *Migration:* pass them by name.
- **`EdhocServer.handle` needs the Echo option of the request**, so that an EDHOC resource of your own is protected from
  floods too. *Migration:* `handle(payload, peer, request.options.echo)`.
- **Java has to catch the `KcoapException` of functions that read bytes**, such as `Cbor.decode`, `CoseKey.fromCbor`
  and `X509Certificate.parse`, and of `resolve` of a `CredentialResolver` or `EndpointResolver`. They list it in `@Throws`
  now, so Swift can catch it; a malformed message ended the process there. *Migration:* catch or declare it.
- **Swift and Java see no default arguments**, so they pass the new parameters too. *Migration:* the
  [API reference](https://adihack.github.io/kcoap/) shows each default. It is false for `custody` of `ping` and
  `bypassesCache` of `CoapRequest`, null for `keyOperations` of `CoseKey` and `receiveBufferSize` of
  `KtorUdpTransport.bind`, and `LENIENT` and `Int.MAX_VALUE` for `strictness` and `maxItems` of `CborReader`,
  `Cbor.decode` and `decodeSequence`. For `CwtClaimsSet`, which has all claims now, they are null, an empty list for
  `audience` and an empty `CborMap` for `otherClaims`. `EdhocClientHandshake`, `PeerSecurity`, `TrustedCredentials`,
  `ReliableTransportConfig` and `CoapServerConfig` have new ones too. Java can no longer call the constructor of
  `TlsClientConfig` with parameters, since one is a `Duration` now: write that call in Kotlin.

Certificates and keys:

- **EDHOC credentials are read strictly.** A CWT Claims Set with lengths in a longer form than needed, a repeated
  label, one that is no integer and no text, or two keys is refused. *Migration:* encode it again, on both sides, since
  EDHOC hashes its bytes.
- **`key_ops` and `alg` of a key and `keyUsage` of a certificate are respected**: a key authenticates only with what
  they allow (RFC 9052 §7.1). For `alg` that is the signature algorithm, by its old or new name, such as EdDSA or
  Ed25519 (RFC 9864); a key for static Diffie-Hellman has none. *Migration:* name the right use. Exchange the bytes of
  a credential instead of building it on both sides, since `CoseKey` now keeps `key_ops`, which 0.1.0 dropped.
- **`EdhocSession.oscoreParameters` and `oscoreContext` refuse a `keyLength` below that of the cipher suite's AEAD**
  (RFC 9528 Appendix A.1). *Migration:* leave it out, or agree on a longer one.
- **Certificates are read as strict DER**, pinned ones too, and `subjectCommonName` is null when there are several.
  *Migration:* issue a refused certificate again.
- **Keys are checked where they come in.** `CryptoBackend.importKeyPair` and `verify` refuse keys that cannot be
  valid, and `CoseKey` a curve that does not belong to the key type. `CoseKey.fromCbor` also refuses a key that still
  has its private part, which a credential made of it would send to every peer. *Migration:* catch the exceptions there.
- **`SecurityContext.derive` and `EdhocSession.oscoreContext` throw an `OscoreException` with `CONTEXT_NOT_DERIVED`**
  when the sequence number store or the crypto backend fails, or the platform lacks the AEAD. *Migration:* catch that,
  and look at its `cause`.
- **`TrustedCredentials.resolve` throws `EdhocException` for a certificate that it cannot use.** *Migration:* catch
  that instead of `CertificateFormatException`.
- **`CwtClaimsSet.confirmationKey` can be null**, since a claims set without a key decodes now. EDHOC still refuses one
  as a credential. *Migration:* handle null where your code reads the key.
- **A `kcwt` from a peer is a `CredentialIdentifier.Kcwt`** and no longer an `Other`, and a `when` over the sealed class
  needs a branch for it. *Migration:* a `CredentialResolver` that read it from `Other.header` takes `Kcwt.token`.
- **`CborMap.sortedDeterministically()` also sorts the maps inside.** *Migration:* make hashes and signatures of such
  a map again.

Sockets:

- **A host that cannot be resolved is always a `CoapException` with `Reason.UNRESOLVED_HOST`**, in requests, in `bind`
  and in `PeerSecurity.install`. TCP and TLS reported `CONNECTION_CLOSED`, and a name given to the default resolver was
  an `IllegalArgumentException`. *Migration:* handle it where you handled those two.
- **`KtorUdpTransport.bind`, `KtorTcpListener.bind` and `KtorWebSocketListener.start` throw an `IOException` that names
  the address** when they cannot listen there, such as for a port that is taken. *Migration:* Java code has to catch it,
  and code that caught a `BindException` catches it instead.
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

Security:

- **`X509PathValidator`** checks a certificate chain up to a trust anchor that you name, and that the certificate is
  the expected peer's (RFC 5280 §6, in the profile of RFC 7925 §4.4). **No revocation, no RSA**, and what it does not
  know, it refuses ([certificates](kcoap-crypto/README.md#certificates)). `X509Certificate` exposes serial number,
  validity, names and uses, and `TrustedCredentials(certificateChains = ...)` finds chains by `x5t`.
- **COSE messages** (RFC 9052) for one signer or recipient: `CoseSign1`, `CoseMac0` and `CoseEncrypt0`. The key decides
  on the algorithm, never the message, and a message whose algorithm is not protected is refused. So are some encodings
  that RFC 9052 allows ([messages](kcoap-cose/README.md#messages)).
- **CBOR Web Tokens** (CWT, RFC 8392): `Cwt` signs and MACs them, and `TrustedIssuers` validates them by the keys of the
  issuers you name, with the audience, the times and the subject. **No revocation**, and a token with a floating-point
  value in any claim is refused ([tokens](kcoap-cose/README.md#tokens),
  [ADR 0029](docs/adr/0029-cwt-credentials.md)). `CwtClaimsSet` has every claim of RFC 8392 now, and a key ID alone in
  `cnf`.
- **Tokens as EDHOC credentials** (`kcwt`, RFC 9528 §3.5): a server trusts the issuer of its devices instead of a list
  of their keys, with `TrustedCredentials(cwtValidator = TrustedIssuers(...))`. What the issuer says about a peer is in
  `EdhocSession.peerCredential.verifiedClaims` ([example](kcoap-edhoc/README.md#tokens-an-issuer-instead-of-a-list)).
- **`ExpiringContexts`**, a repository around another one, ends an OSCORE context when the token or certificate of its
  peer expires, on servers that are given it ([guide](docs/guide-client-server.md#clients-with-a-token)). Without it the
  context stays, since EDHOC looks at the credential during the handshake only.
- **`KtorTlsListener`**, a `coaps+tcp` server on the JVM and Android, with optional or required client certificates that
  access policies see as `peerIdentity`. Clients send theirs with `TlsClientConfig.identity`. Certificates only, no
  pre-shared or raw public keys ([TLS](docs/platforms.md#tls-support-per-runtime)).
- **Resources that ask for fresh requests** (RFC 9175 §2.3), with `freshness = RequestFreshness(within = 30.seconds)`,
  under OSCORE or TLS. `CoapClient` does its part by itself, and only the first of several requests takes one round trip
  more ([guide](docs/guide-client-server.md#fresh-requests)).
- **OSCORE with a pre-shared key and nothing to store** (RFC 8613 Appendix B.2): with `ServerRederivation` and
  `ClientRederivation` the two sides derive new keys after a restart of either one, for one more round trip. libcoap has
  that too, with `rfc8613_b_2`. **No forward secrecy**, which EDHOC has
  ([guide](docs/getting-started.md#oscore-with-pre-shared-keys)).
- **OSCORE messages that a proxy cut into blocks are put together before they are decrypted** (Outer Block options, RFC
  8613 §4.1.3.4.2), by servers and clients, the EDHOC + OSCORE request included. Every block failed on its own before.
  `CoapEndpointConfig.maxUnfragmentedSize`, 65 535 bytes by default, bounds one message, and what kcoap protects in one
  piece.
- **A client chooses a connection identifier for EDHOC that no other session or context of its own has** (RFC 9668
  §4.1.1). `EdhocClientHandshake.over` sees to that with the client's `PeerSecurity`; without one, give all handshakes
  the same `ClientContexts`.
- **`OneContextPerCredential`**, a listener for `EdhocServer`, removes a client's old context, and with it its
  observations, when the client runs EDHOC again, also one from a key update. Only where each device has a credential of
  its own. For devices with tokens, `clientOf` says what stays the same when a token is renewed.
- **`EdhocException.isTransient`** tells a server that is busy or failed itself, and a proxy that did not reach it, from
  a refusal, so that an application that observes for good knows which handshake to try again
  ([guide](docs/guide-client-server.md#observing-for-good)).
- **`CoapServer.recheckObservations()`** ends the observations of clients that lost their right at once, not only at
  the next notification.
- **Build provenance**: `gh attestation verify` shows which commit and workflow built an artifact on Maven Central
  ([releasing](docs/releasing.md#build-provenance)).

Everything else:

- **A response cache in the client** (RFC 7252 §5.6), with `responseCache = ResponseCacheConfig()` in
  `CoapClientConfig`. Each security context has its own responses. Call `CoapClient.clearCache()` when a user signs
  out ([guide](docs/guide-client-server.md#caching-responses)). `bypassesCache` in a request goes past it.
- **Requests through a CoAP proxy** (RFC 7252 §5.7.2), with `proxy = CoapUri.parse("coaps+ws://gateway.example.org")` in
  `CoapClientConfig`: a browser reaches a `coap://` device that way. Observing, transfers in blocks and the response
  cache work as without one. The proxy reads everything that OSCORE does not protect. `PeerSecurity` keeps a protection
  for each server behind the proxy, and `CoapMessage.proxiedOrigin` tells one of your own which server a request is for.
  A client that wrote the options for the proxy itself [has to change](#changed-breaking).
- **A server can be a forward proxy** (RFC 7252 §5.7.2), with `proxy = ForwardProxy(addresses, policy, upstream)` in
  `CoapServerConfig`: browsers come over WebSockets, and it asks devices over UDP. It forwards nothing but to servers
  that you list in `ProxyTargets` or that a `ProxyPolicy` of your own permits, and has limits per client and per server,
  also for observations and for the messages that a client may cause.
  Observe, transfers in blocks, No-Response and Hop-Limit (RFC 8768) work through it, and OSCORE and EDHOC end to end.
  No cache, no HTTP and no reverse proxy ([guide](docs/guide-client-server.md#a-proxy-for-other-servers)).
- **`CoapClient.send`** for a request whose answer nobody needs (No-Response, RFC 7967), such as a measurement that the
  next one replaces. It returns when the request was acknowledged, or went out where nothing acknowledges it.
- **`DnsEndpointResolver`** looks up the host names of `coap://` URIs. The default resolver still refuses them, so
  nothing asks DNS unless you choose to.
- **`KtorUdpTransport.bind(receiveBufferSize = ...)`** asks the system to keep more of the datagrams that arrive in a
  burst, such as the acknowledgements of a thousand observers. *Migration:* a call from Swift has to pass
  `receiveBufferSize: nil`, or a size.
- **Post-quantum EDHOC on every target**, with the new module [`kcoap-crypto-pq`](kcoap-crypto-pq/README.md):
  ML-KEM-512/768/1024 and ML-DSA-44/65/87 in common Kotlin, as `PostQuantumCryptoBackend(DefaultCryptoBackend())`. It is
  kcoap's own code, tested against Bouncy Castle and with the vectors of NIST and Wycheproof, and nobody outside the
  project has audited it. On the JVM and Android `kcoap-crypto-bc` stays the better choice.
- **EDHOC suites 0, 1, 4, 5 and 6 on every Android version from 8.0 on**, with Bouncy Castle.
  `BouncyCastleCryptoBackend` also supplies X25519, Ed25519 and ChaCha20/Poly1305 where the platform lacks them. Without
  it, Android has suites 2, 3 and 24, and newer versions some of the others
  ([by API level](docs/platforms.md#algorithms-and-edhoc-suites-per-target)).
- **A durable store for the sequence numbers of OSCORE, to copy into an application**: the README of kcoap-oscore has one
  for the JVM and Android and one for iOS, macOS and Linux, both tested
  ([stores](kcoap-oscore/README.md#writing-a-durable-store)).
- **64-bit ARM Linux**, such as a Raspberry Pi with a 64-bit system, as the target `linuxArm64`: everything that Linux on
  x64 has, from the same code and dependency lines. The device needs glibc 2.25 or newer. The tests run on an ARM server,
  not on such a board ([what a device needs](docs/platforms.md#a-device-with-arm-linux)).
- **`CoapUri.resolve`** for links, and **`RequestContext.etagOf`** for handlers without a version of their own.
- **For CBOR and COSE**: `CborStrictness` and `maxItems` for `CborReader` and `Cbor.decode`,
  `CborMap.hasDuplicateKeys()`, `CoseKey.keyOperations` and `permitsAlgorithm`. **Nobody checks the times of a CCS**, a
  claims set without a signature; the KDoc of `CwtClaimsSet` shows how to. For a token `TrustedIssuers` does.
- **Independent peers for EDHOC over CoAP**, which 0.1.0 had tested against itself only: CI runs the EDHOC + OSCORE
  request (RFC 9668) in both roles against Eclipse Californium and aiocoap. libcoap and aiocoap also run over a path
  that loses, repeats and reorders datagrams ([interop](interop/README.md)).
- **For authors of a crypto backend**: `HostileInputConformanceTest` in kcoap-crypto-testsuite, with 125 cases of
  Project Wycheproof, and two functions of `AesBlockCipher` for many blocks in one call, which you may override. The
  suites for ML-KEM and ML-DSA ask for more, too: 98 of Wycheproof's cases for rare values and bounds, and that no
  signature has a second encoding, by another form of its hint or by a byte in front of it.

### Changed

- **Rejected input from a peer is logged at DEBUG**, for OSCORE and EDHOC too, since anybody can send it. ERROR lines
  name the step and the peer. *Migration:* let alerts [count events](docs/operating.md#metrics) instead of log lines.
- **An error about malformed input says less to the peer**: "Malformed message_1", with the reason in the exception
  only.
- **In a browser, a WebSocket that does not open fails with a message that lists what may be wrong**, such as an origin
  missing from `allowedOrigins`. It was the browser's event, which says nothing.
- **The ETags that the server makes itself differ after a restart and between replicas.** *Migration:* set your own,
  such as a version, where downloads have to go on.
- **An observer that went away is forgotten after 100 Non-confirmable notifications**, since the next one is Confirmable
  (`CoapServerConfig.maxNonConfirmableNotifications`). An authenticated one got them for up to a day.
- **Large bodies take less memory and processor time.** A body is no longer copied for each of its blocks, and AES-CCM
  hands all blocks of a message to the platform in one call ([performance](docs/performance.md)). On Node.js, 1 KB took
  about a millisecond and takes less than 0.2 now.
- **kcoap builds with ktor 3.6.3** instead of 3.6.1. A Gradle build that has an older ktor of its own gets this one
  ([ktor's releases](https://github.com/ktorio/ktor/releases)).
- **`kcoap-crypto-bc` builds with Bouncy Castle 1.87** instead of 1.86
  ([its releases](https://www.bouncycastle.org/download/bouncy-castle-java/)).
- **`close()` of a TCP connection may take up to a second**, when the peer does not close its side.
- **A name lookup never blocks the caller's thread**, and on the JVM every address of a host is tried.
- **The minified bundle of a small browser client** has grown from 1 149 569 to 1 360 187 bytes (366 722 with gzip).

### Fixed

CoAP:

- **Requests at the same time to one resource get their own answers when these take several blocks.** Of several POST,
  PUT, PATCH, iPATCH or FETCH requests all but one failed, or got blocks of another one's answer. They carry a
  Request-Tag of about 4 bytes now. Several GETs of a resource that changes with every read all come to an end.
- **A FETCH never gets the answer to another query.** Two with different bodies shared an observation.
- **Nor does a GET with a body, to which CoAP gives no meaning but a server may.** Next to another GET of the resource,
  one of the two could get the rest of the other one's answer; it shared that one's observation, and a download that
  started over asked without the body. It has a Request-Tag of its own now, and its body in the request for each block.
- **Uploads in blocks work with If-None-Match and No-Response**, and a server answers 4.08 when a block comes again
  with other bytes.
- **A large upload under OSCORE gets through a proxy on TCP or WebSockets to a server on UDP**, which answered 4.00 to
  blocks that are for connections only.
- **An upload in blocks reaches a handler that asks for an Echo value itself.** The client repeated only the last block
  with the value, which the server refused; now all go again, with Q-Block too.
- **A request answers two Echo challenges in a row**, such as that of OSCORE after a restart of the server and then one
  of the resource. The caller got the second 4.01.
- **Downloads and observations go on when the resource changes meanwhile**, and an observation outlives a large
  notification that cannot be downloaded.
- **Block-wise bodies with a wrong or missing block are refused.** They were returned shifted or without their start.
- **A client that ends an observation while a notification arrives still tells the server.** It took the notification
  for the answer, and if the server had not got the request, it kept the observer until its next notification.
- **No notification comes late** (RFC 7641 §4.5). A client that registered again while one was prepared could get it
  afterwards, and keep an older state than the server's.
- **A server that gets no more requests frees what block-wise transfers left behind.** By default up to 64 uploads, of
  1 MiB at most, and 64 answers stayed in memory after their 247 seconds until another transfer started. So did answers
  held back from clients that never proved their address.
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
- **Things that happen in the same moment no longer undo each other**, where several threads run. A request on a
  connection that had just become ready waited until it closed. A client forgot the Hold-Off of a server that closed the
  connection right after its Release. An observer could miss the latest state when its acknowledgement and the next
  change came together. And closing a `CoapServer` twice cut off the next one on the same endpoint.
- **Two busy peers on one connection no longer stop reading each other**, and a slow link is not taken for a dead one,
  down to about 17 KB/s.
- **A request names the address of its URI when a resolver sends it to another one**, in Uri-Host and Uri-Port.
- **A client that gets many messages from one server no longer drops what follows**, answers included. About 70
  Non-confirmable or 40 Confirmable notifications a second were enough. The default has room for 220 Confirmable ones
  now; raise `maxDeduplicationEntriesPerPeer` for more.
- **With Q-Block on**, a client falls back when the server acknowledges a request before it rejects Q-Block. A
  Non-confirmable request works when the round trip takes more than 4 seconds. An observation by FETCH goes on when an
  empty first answer is lost. A download no longer waits 45 seconds when its second block overtakes the first. A server
  registers and notifies observers that asked for one block. Over TCP and WebSockets a registration that timed out
  leaves no observer behind, and an upload gets its response when the server verified the last block before an earlier
  one.
- **A path or query that is not UTF-8 is refused** with 4.02 (RFC 7252 §3.2). The bad bytes were replaced, so different
  paths led to one resource.
- **Only the first block of a large answer acknowledges the upload that it answers** (RFC 7959 §2.3), not every one.
- **`CoapUri.parse` keeps emoji** next to a percent-encoding, and does not read `coap://h:80x/` as port 80.
- **`CoapUri.toString` encodes every host that is no address.** One with a colon, which a peer can put into Uri-Host, went
  into logs as it was, line breaks included.
- **With several log sinks, one that throws no longer keeps the record from the others.** And changes that several
  threads make with `KcoapLogging.configure` at once are all kept.

OSCORE and EDHOC:

- **The EDHOC + OSCORE request (RFC 9668) no longer loses the handshake** when the first request is lost, cancelled or
  too large. *Migration:* make the first request a short, Confirmable one, since the others wait for its answer. That
  wait does not count towards `requestTimeout`, so put a `withTimeout` around a call that must end in time.
- **`EdhocServer` takes C_R from `connectionIdentifiers` of its configuration**, which it ignored. A server behind a proxy
  wants a longer one than the random byte that is the default, or anybody can end the handshakes of others there
  ([operating](docs/operating.md#a-coap-proxy-for-devices)). *Migration:* a server whose configuration has a `fixed` one
  completes one handshake only; leave it out.
- **With Q-Block on, the first request after an EDHOC handshake can have a large body**, for one more round trip. The
  handshake was lost, or the upload refused, since blocks got to the server before the last EDHOC message.
- **A transfer in blocks ends in the security context it began in** when a new EDHOC handshake replaces that meanwhile.
  An upload failed with 4.08, and a download went on as the new identity. Where the old context cannot be used any more,
  the call begins again in the new one, unless a POST or PATCH may have run by then. With Q-Block it fails.
- **OSCORE works with bodies of 64 KiB and more** where the Max-Message-Size allows them.
- **After a restart of a server, copies of one recorded request no longer keep out the requests of others.** Each took a
  place among those that the server remembers for 45 seconds.
- **An ID Context of more than 255 bytes that requests should carry is refused at once**, not at the first request.
- **The client tells the server when message_2 or message_4 fails.** The server kept the session for 93 seconds, and
  refused the client after eight failures.
- **An `EdhocSession` that is destroyed during a `keyUpdate` stays destroyed**, and of two updates at the same time one
  fails with an `IllegalStateException`. They could leave keys that the peer does not have.
- **Several credentials with one `kid` are all tried**, also when one of them has a key that is off its curve.

Sockets:

- **The last message before a close of a TCP connection arrives.** When something from the peer was still unread, the
  system reset the connection: in a test on the JVM, 6 to 11 % of closes lost some of the 200 kB just written.
  WebSocket clients on the JVM and Android could lose their last message, too.
- **An Android app can open `coap+tcp` and `coaps+tcp` connections from its main thread.** It got a
  `NetworkOnMainThreadException`, since the connectors connected on the caller's thread.
- **A TCP connection that the peer reset is a failure on the JVM and Android**, not an orderly end.
- **On Linux native and Apple a `KtorTcpListener` can bind its port again right after a restart**, and small messages
  are sent at once.
- **On the JVM and Android the port is free when `close()` returns**, of a `KtorUdpTransport` or a `KtorTcpListener`. A
  server that started again at once could find it taken.
- **More than 64 transports, connectors or listeners no longer stop the whole process.** Each held a thread of
  `Dispatchers.IO`. Where there are many, still give them one `SelectorManager`.
- **Swift can catch a malformed URI given to a request, a port that is taken, and a sequence number store that fails.**
  Each ended the process.
- **IPv6 link-local peers can be reached.** They are reported with their interface, `fe80::1%eth0`. *Migration:* code
  that stores such an endpoint sees the zone.
- **Closing a `KtorWebSocketListener` no longer cuts its clients off.** Its server stopped before the last messages and
  the Close frames had gone out. It now waits for the clients' own Close frames, for a second at most.
- **`close()` of a `KtorWebSocketListener` or a `CoapServer` runs to its end in a cancelled coroutine**, such as in a
  `finally`, or in a handler that closes its own server. The server could stay and keep its port, also after a
  cancelled `KtorWebSocketListener.start()`.
- **On the JVM and Android a `KtorTcpListener` accepts again after an `accept()` that was cancelled.** The next calls
  failed until a client connected, and a connection that came at that moment was never closed. A `CoapEndpoint` does not
  cancel these calls.
- **A connection that ends says why**, also when a write failed first: the error has the reason of the peer's Abort,
  Release or WebSocket Close frame. A WebSocket's `connect` fails at once when its `HttpClient` is closed.
- **A TLS handshake that stalls fails after 10 seconds** (`TlsClientConfig.handshakeTimeout`).

### Building kcoap

For contributors: the tests on Android emulators (`scripts/test android`) and in Chrome and Firefox
(`scripts/test browser`), checks of the style, the documents and the coverage of each module, cross-tests that fail
instead of skipping, a fuzzer and a load generator for running clients and servers, soaks every night, and a release
that can be run again ([CONTRIBUTING.md](CONTRIBUTING.md), [testing](docs/testing.md), [releasing](docs/releasing.md)).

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
