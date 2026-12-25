# kcoap-transport-ktor

UDP and TCP transports on [ktor-network](https://ktor.io/docs/server-sockets.html) for the targets that have
sockets (the SOCKETS tier): JVM (and so Android), Apple and Linux; not the web. Browsers have no UDP or
TCP; they use `kcoap-transport-ktor-websocket` and reach devices through a proxy (see
`docs/architecture.md`). TLS for `coaps+tcp`, client and server, is on the JVM and Android, with the
platform's own TLS.

This is the ktor adapter, so ktor's types are part of its API: `bind()` and the TCP connector take an
optional `SelectorManager` from ktor-network, and every entry point an optional `LoggerFactory` from
kcoap-common. The module exports both dependencies (`api`), so a caller can pass either without adding
it, and its ABI follows ktor-network's. It also exports `kcoap-coap`, for `DnsEndpointResolver` and the
`CoapException` of a host that cannot be resolved.

- `KtorUdpTransport`: a `DatagramTransport` for `coap` over UDP.
  - `KtorUdpTransport.bind(host, port, maxDatagramSize)` binds a socket; port 0 picks a free one.
  - Peers are `Endpoint.Udp` in `IpLiteral` canonical form (dotted IPv4, RFC 5952 IPv6, IPv4-mapped
    as IPv4), built from the raw address and never from a reverse DNS lookup, so CoAP matches
    responses by endpoint equality. An IPv6 link-local peer has its interface as zone, `fe80::1%eth0`,
    written as the application last sent to it.
  - An empty datagram (RFC 768) is reported like any other and harms nothing; the CoAP layer drops it.
  - `maxDatagramSize` defaults to 1152 bytes, RFC 7252 §4.6's message size for an unknown path; the
    CoAP layer derives block sizes from it. Larger datagrams are still received.

- `KtorTcpConnector` and `KtorTcpListener`: `coap+tcp` (RFC 8323) connections, opened on demand by
  the CoAP client and accepted by the server; accepted peers are `Endpoint.Tcp` in `IpLiteral` form.
  The adapter only moves bytes; framing is common code in `kcoap-coap-message`, CSM and signaling in
  `kcoap-coap`.
  - The connector looks a host name up off the caller's thread and tries its addresses in the platform's order,
    each but the last for 5 seconds. A host without an address fails with `UNRESOLVED_HOST`.
  - Closing the connector or the listener leaves its open connections open, as `Connector.close` and
    `ConnectionListener.close` say.
  - `close()` waits. If something was written, it ends its own direction and gives the peer up to 1 second to end the
    other one, so that the last message is not lost to a reset. On the JVM the peer first has 5 seconds to take what
    was written. One that does not read is reset then, so it holds no socket and no memory. On the native targets the
    system goes on sending after `close()` has returned.
- `DnsEndpointResolver`: looks up the host names of `coap` URIs, which `EndpointResolver.Default` refuses. It takes
  the first IPv4 address, or IPv6 with `prefersIpv6 = true`, and gives a lookup 5 seconds.

```kotlin
val transport = KtorUdpTransport.bind(port = 5683)
val server = CoapServer(transport, scope) { resource("hello") { get { CoapResponse.content("Hello") } } }
val client = CoapClient(KtorUdpTransport.bind(), scope, CoapClientConfig { resolver = DnsEndpointResolver() })
client.get("coap://device.example/hello")
```

```kotlin
val server = CoapServer(listOf(KtorTcpListener.bind(port = 5683)), scope) { ... }
val client = CoapClient(listOf(KtorTcpConnector()), scope)
client.get("coap+tcp://127.0.0.1/hello")
```

## Why ktor-network, and where not

It is the one socket library that runs from common code on every kcoap target that has sockets (JVM, Apple and
Linux). On the JVM the transports use its sockets. On the native targets they use only its selector, which waits
until a socket is ready, and make the socket calls themselves (`PosixSocket`), because ktor-network 3.6.1 has two
bugs there that a CoAP server cannot live with (`UpstreamKtorNativeSocketsTest`):

- **An empty UDP datagram ends the socket.** ktor takes the 0 that `recvfrom` returns for it for a closed socket and
  stops receiving, so one packet from anybody stopped a server.
- **IPv6 addresses are left out.** The address ktor hands to the system is always `::`. A listener on `::1` listened
  on every interface, and a connection to any IPv6 host opened to this one.

What is left of ktor on the native targets sets one limit: its selector serves only descriptors below 1024, and ends
the process for a greater one. The transports refuse such a socket instead
([docs/platforms.md](../docs/platforms.md#udp-and-tcp-sockets-per-target)).

## TLS: `coaps+tcp` on the JVM

`KtorTlsConnector` and `KtorTlsListener` run `coaps+tcp` (RFC 8323 §8.2, §9.1) on the JVM and Android, over the same TCP
connections as above and with the platform's own TLS, JSSE's `SSLEngine`
([ADR 0018](../docs/adr/0018-tls-from-the-platform.md)). No library comes with it.

```kotlin
val tls = KtorTlsConnector(TlsClientConfig(trust = TlsTrust.Anchors(listOf(deviceCa))))
val client = CoapClient(listOf(KtorTcpConnector(), tls), scope)
client.get("coaps+tcp://gateway.example.org/sensors/temp")
```

```kotlin
val config = TlsServerConfig(
    identity = TlsIdentity(keyStore, password),
    clientCertificates = TlsClientCertificates.Required(TlsTrust.Anchors(listOf(clientCa))),
)
val server = CoapServer(listOf(KtorTlsListener.bind(config, port = 5684)), scope) { ... }
```

**The connector authenticates the server by certificate.** The chain must be valid under `TlsClientConfig.trust`, the
platform trust store by default or `TlsTrust.Anchors` for a private CA or a device's self-signed certificate, and must
name the host of the URI by its subjectAltName (RFC 9525 §6, IP literals by their octets, never the Common Name). A
`CertificatePinner` then checks the validated path on top, for example against SPKI SHA-256 pins
(`CertificatePinner.publicKeySha256`, RFC 7469 §2.4). The connection reports that path, end-entity first and trust
anchor last, as its `PeerIdentity.Certificate`. On Android, `TlsTrust.Platform` is checked with the host through
`android.net.http.X509TrustManagerExtensions`, so the app's network security configuration applies per domain,
`<pin-set>` included; without the host, a configuration with a `<domain-config>` would refuse every chain. That path has
not run on Android yet.

**The listener shows a certificate**, and asks clients for theirs if `TlsClientCertificates` says so. Handlers and
access policies see it as `peerIdentity`. Handshakes run beside each other, 128 at a time and for 10 seconds each by
default, so clients that stall hold nobody up. One that fails is logged at DEBUG.

On both sides:

- **TLS 1.3 and 1.2**, with the three suites of TLS 1.3 and the ECDHE suites over AES-GCM for 1.2 (RFC 9325 §4.2). No
  RFC 7925 CCM_8 suite, which JSSE does not have.
- **ALPN `coap`.** RFC 8323 §8.2 requires it on every port but 5684, so a peer that does not negotiate it there is
  refused unless `allowsAnyPortWithoutAlpn` is set. Android has ALPN from API level 29 on; below it, ports other than
  5684 are refused with an error that says so, unless that is set.
- **An end without close_notify is an error**, not the end of the stream (RFC 8446 §6.1): someone on the path may have
  cut the connection. A fatal alert is named in the exception, and a renegotiation ends the connection.
- **Closing** a connection sends close_notify after what was written, and then closes the TCP connection as above, so a
  peer that does not read holds it for about 6 seconds at most. Closing the connector or the listener leaves its
  connections open. Android 8.0 and 8.1 have no close_notify ([platforms](../docs/platforms.md#clients)).
- **Certificates only**: no PreSharedKey or RawPublicKey mode.
- **The JVM and Android only.** On Linux native and Apple platforms there is no TLS yet: servers there terminate it at a
  reverse proxy in front of `KtorTcpListener`, which keeps the scheme `coap+tcp`
  ([ADR 0010](../docs/adr/0010-server-side-tls.md)). `NativeTlsUnavailableTest` watches whether ktor brings some.

Per runtime: [docs/platforms.md](../docs/platforms.md#tls-support-per-runtime).

## Not here

WebSockets are in `kcoap-transport-ktor-websocket`. Planned: multicast, which needs platform APIs
(`docs/architecture.md`, "Platform adapters").

## Verification

The UDP and TCP tests are common and use real sockets on IPv4 and IPv6 loopback, on the JVM, `linuxX64`, `macosArm64`
and the iOS simulator. `KtorUdpTransportTest` and `KtorTcpTransportTest` have the ordinary cases; `AwkwardUdpPeersTest`
and `AwkwardTcpPeersTest` empty and largest datagrams, resets before the accept and in the middle of a message,
half-closed streams, single bytes, and ports bound again; `ConnectorCloseTest` and `ListenerCloseTest` connections that
outlive their connector or listener; `StalledPeerCloseTest` (JVM) peers that read slowly or never while a connection
closes; `CancelledCloseTest` transports closed by a cancelled coroutine; `ZoneTest` link-local peers, on an interface of
the host if it has one with such an address; `HostLookupTest`, `ConnectorLookupTest` and `DnsEndpointResolverTest` host
names, mostly on virtual time; `EndpointOverRealSocketsTest` a CoAP client and server over all of it. On the native
targets `PosixSocketTest` fills the process's descriptors up to the selector's limit, and
`UpstreamKtorNativeSocketsTest` pins the bugs of ktor's native sockets, so that a fix is noticed.

The TLS tests are on the JVM, with certificates the test writes in DER. `TlsStreamTest` runs two `TlsStream`s against
each other in memory: records in single bytes, cut off, changed and too long, new keys and renegotiations, a handshake
that stalls, client certificates and resumed sessions. It runs for every pair of the JDK's TLS and Android's, which is
Conscrypt built for a JVM (2.5.2, a test dependency; skipped where its native library does not load, and required on
Linux x86-64). `AndroidTlsTest` has the connector and the listener on it, and that certificates are not checked on the
caller's thread, and `TlsEngineStatesTest` what other versions of its engine say. `KtorTlsConnectorTest` has the
connector against the JDK's `SSLSocket`: TLS 1.2 and 1.3 with ECDSA and RSA, the validated path, untrusted,
expired and misnamed certificates, the pinner, client certificates, the ALPN rule (on port 5684 itself when the
test can listen there, and on a platform without ALPN), and what the ClientHello offers.
`KtorTlsListenerTest` has the listener: client certificates, stalled handshakes, slow keys, 50 connections at once,
peers that read slowly or never, a client on ktor's TLS as kcoap 0.1.0 had. `CertificatePathTest` has the path to the
trust anchor among certificates a peer made up. `CoapOverTlsTest` runs CoAP over both. `ServerIdentityTest` has RFC
9525's name rules, `HostAwareTrustTest` the host-aware check with a stand-in for Android's wrapper, and
`CioWebSocketNameCheckTest` pins ktor's weaker name check through its CIO WebSocket client. The libcoap interop tests
in `kcoap-coap/src/jvmTest` cover UDP and TCP and, in `KcoapClientAgainstLibcoapTlsTest` and
`LibcoapClientAgainstKcoapTlsTest`, `coaps+tcp` in both roles against libcoap 4.3.5b on OpenSSL.
