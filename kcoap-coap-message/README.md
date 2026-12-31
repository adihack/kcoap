# kcoap-coap-message

CoAP's wire vocabulary: the message model, options, URIs and link format, the codecs for every CoAP
framing, and the message-security SPI that OSCORE implements. Common Kotlin with no I/O, no coroutines
and no state of its own; it depends only on `kcoap-common` and `kcoap-transport` (for `Endpoint` and
`CoapScheme`).

It is the stable layer the rest builds on. [kcoap-coap](../kcoap-coap/README.md), the endpoint stack with
`CoapClient` and `CoapServer`, depends on it with `api`, so an application that uses the stack gets it
without declaring it. [kcoap-oscore](../kcoap-oscore/README.md) depends on this module only, not on the
stack, so OSCORE can protect messages of another CoAP stack, a proxy or a gateway.

Such a caller takes over what kcoap-coap's stack does with the message-security SPI, as the KDoc of
[`MessageSecurity.kt`](src/commonMain/kotlin/dev/kcoap/coap/security/MessageSecurity.kt) and
[`ResponseVerification.kt`](src/commonMain/kotlin/dev/kcoap/coap/security/ResponseVerification.kt) states.
The security layer only verifies and reports, so a caller that skips one of these duties fails open
(kcoap-oscore's README gives them with their RFC 8613 sections):

1. Never process the `message` of an `UnprotectedRequest` whose `challenge` is not null; send
   `protectResponse(challenge)` instead (OSCORE's freshness check after a restart).
2. Treat null from `unprotectRequest` as an unauthenticated request, refused unless the resource is public
   ([ADR 0008](../docs/adr/0008-fail-closed-message-security.md)).
3. Act only on `ResponseVerification.Verified`; never repeat a request, continue a body or end an
   observation on `Unverified`. A body begun again in a new context after the server dropped the old one is the one
   exception kcoap-coap makes (ADR 0008).
4. Assign the token and the Message ID before `protectRequest`, and keep them.
5. Use one `UnprotectedRequest` for every response to its request, notifications and Q-Block blocks
   included, and one `ProtectedRequest` for every response it verifies. Protect the later blocks of a body with
   `ProtectedRequest.protectInSameContext` of its first request, and the end of an observation with that of its
   registration: the server takes them from no other context.
6. Give `protectRequest` the largest message the link carries, call `ProtectedRequest.onExchangeEnded()` once no
   further response can come, whatever ended the exchange, and `prepareBody` before a Q-Block body (RFC 9177) takes the
   peer's NSTART slot or sends several blocks, and again without `mayWait` once it has the slot (EDHOC + OSCORE needs all
   three, RFC 9668 §3.2). When `prepareBody` throws a `MessageSecurityException`, use RFC 7959 for that body.
7. Put a protected message that a proxy cut into blocks together before `unprotectRequest` or `unprotectResponse` gets it
   ([ADR 0022](../docs/adr/0022-outer-blocks.md)).

## Packages

| Package | What |
|---|---|
| `dev.kcoap.coap` | `CoapMessage` and its `Builder`, `CoapCode`, `CoapMessageType`, `CoapOption`, `OptionSet` and its `Builder`, the option registry `CoapOptions` with `OptionDefinition` and each option's OSCORE class, `ContentFormat`, `BlockOption`, `CoapUri`, the application model `CoapRequest` and `CoapResponse`, `LinkFormat` and `WebLink` (RFC 6690), and `SignalingOptions` (RFC 8323 §5.2) |
| `dev.kcoap.coap.codec` | `MessageCodec`; `UdpMessageCodec` (RFC 7252 §3); `ReliableMessageCodec` for TCP and WebSocket framing and `ReliableStreamDecoder` for byte streams (RFC 8323 §3.2, §4.2); `CoapFormatException`. `OptionCodec`, the option encoding shared with kcoap-oscore, is `@InternalKcoapApi` |
| `dev.kcoap.coap.security` | The message-security SPI: `ClientMessageSecurity`, `ProtectedRequest`, `ServerMessageSecurity`, `UnprotectedRequest`, `SecurityIdentity`, `CacheScope`, `ResponseVerification`, `MessageSecurityException` |

```kotlin
val request = CoapMessage.request(CoapCode.GET) {
    messageId = 0x1234
    token = byteArrayOf(0x4a)
    options { uriPath("sensors/temperature") }
}
val datagram = UdpMessageCodec.encode(request)          // RFC 7252 §3
check(UdpMessageCodec.decode(datagram) == request)
val frame = ReliableMessageCodec.WebSocket.encode(request)  // RFC 8323 §4.2: no type, no Message ID
```

## Implemented

- **Messages, RFC 7252 §3 and §5.10**: header, token, options and payload; every option of the registry
  with its format, length bounds and repeatability (Uri-*, Location-*, ETag, If-Match, If-None-Match,
  Content-Format, Accept, Max-Age, Proxy-*, Size1, plus Observe from RFC 7641, Block1, Block2 and Size2 from
  RFC 7959, No-Response from RFC 7967, OSCORE from RFC 8613, Hop-Limit from RFC 8768, Echo and Request-Tag
  from RFC 9175, Q-Block1 and Q-Block2 from RFC 9177, EDHOC from RFC 9668), and each option's OSCORE class
  (RFC 8613 §4.1). Unknown options are kept and treated as Class E.
- **URIs, RFC 7252 §6 and RFC 8323 §8**: `coap`, `coaps`, `coap+tcp`, `coaps+tcp`, `coap+ws` and `coaps+ws`
  URIs to and from Uri-Host, Uri-Port, Uri-Path and Uri-Query, with percent-encoding in strict UTF-8. Dot segments
  are resolved (RFC 3986 §5.2.4) and never become a Uri-Path; `CoapUri.resolve` resolves a relative reference
  (RFC 3986 §5.2). For a request that goes to another endpoint than the URI names, such as a gateway,
  `toOptions(destinationHost, destinationPort)` adds the Uri-Host and Uri-Port the server then needs.
- **Link format, RFC 6690**: parsing and serializing `/.well-known/core` documents, with the `osc`
  attribute of RFC 8613 §9.
- **Caller input and peer input.** `CoapUri.parse` and `LinkFormat.parse` take text the application
  supplies and throw `IllegalArgumentException` on a malformed one, a mistake of the caller.
  `CoapUri.parseOrNull`, `CoapUri.resolveOrNull` and `LinkFormat.parseOrNull` take text a peer sent, such as a
  `/.well-known/core` document and the link targets in it, and return null instead of throwing. `CoapUri.fromOptions` rebuilds a
  URI from options the application built; `CoapUri.fromOptionsOrNull` from the options of a received request,
  returning null for one no URI has, such as an empty Uri-Port (the port 0). An option may arrive with a
  value of any length: `CoapOption.toString` prints them all, and `OptionSet`'s typed properties ignore an
  elective option whose length is outside its definition's range (RFC 7252 §5.4.3), so a 5-byte Observe
  reads as none and a 5-byte Max-Age as the default 60. A critical one makes its message unacceptable, which
  kcoap-coap's stack checks before anything reads it. `CoapUri.parse` lists
  `IllegalArgumentException` in `@Throws`, since URIs are often typed in: on Apple platforms Swift catches a
  malformed one as an `NSError` (`try CoapUri.Companion.shared.parse(text:)`).
- **Value types**: `CoapRequest` and `CoapResponse` are equal by their parts (the body by content); `CoapUri`,
  `WebLink` and the messages copy the lists and byte arrays they are given. `CoapResponse.from(message)`
  takes the response out of a message; `CoapMessageType.fromValue` returns null for a value no type has.
- **Codecs**: the UDP header (RFC 7252 §3), the TCP and WebSocket framings of RFC 8323 §3.2 and §4.2, and a
  stream decoder that bounds the message size. Malformed input fails with `CoapFormatException`, never with
  another exception.
- **Message-security SPI**: where RFC 8613 Figure 1 puts OSCORE, between the request/response layer and the
  messaging layer. kcoap-coap's stack calls it, kcoap-oscore implements it, and kcoap-edhoc-oscore decorates
  it (RFC 9668). Its operations list `MessageSecurityException` and `CancellationException` in `@Throws`,
  which every implementation inherits; `MessageSecurityException` is a signal between the layers, not a
  `KcoapException`, and kcoap-coap translates it at its boundary.

## Not here

Everything that sends, waits or keeps state per peer is in kcoap-coap: the endpoint and its messaging
layers, tokens and Message IDs, Block-wise, Observe, Q-Block, the client and the server, and
`CoapException`, which reports how an exchange failed.

## Verified by

- `UdpMessageCodecTest`: RFC 8613 Appendix C messages byte for byte, and the RFC 7252 §3 header rules.
- `ReliableMessageCodecTest`: the RFC 8323 §3.2 length forms and the WebSocket framing (§4.2).
- `CodecFuzzTest`: mutated messages from `kcoap-testkit`'s `ByteMutator` either decode or fail with
  `CoapFormatException`.
- `CoapModelTest` and `CoapOptionsTest`: codes, options, builders, Block options, URIs, the option
  registry, and `CoapRequest` and `CoapResponse`.
- `OptionLengthTest`: every registered option with every length from 0 to 9 bytes and beyond its range: which
  typed properties ignore it (RFC 7252 §5.4.3), and that printing one never throws.
- `LinkFormatTest`: the RFC 6690 §5 example document both ways, flags, escapes and quoted commas, malformed
  documents, and the §4.1 query filters.
- `PeerInputFuzzTest`: link-format documents and URIs mutated by `ByteMutator`, as a peer might send them:
  `parseOrNull` never throws, `IllegalArgumentException` least of all, and `parse` agrees with it.
- `SignalingOptionsTest`: the RFC 8323 §11.2 registry per signaling code, and how a signaling message
  prints its options (§5.2).
- `MessageSecurityTypesTest`: the SPI's values on their own: `MessageSecurityException`'s defaults and its
  copied error body, `UnprotectedRequest.challenge`, `ResponseVerification`.
- In kcoap-coap, how the stack uses these types: `/.well-known/core` in `DiscoveryTest`, the CSM, Ping,
  Pong, Release and Abort signals in `SignalTest`, and the message-security SPI with a fake OSCORE-like
  layer in `MessageSecurityTest`, `AccessPolicyTest` and `UnverifiedResponseTest`. kcoap-oscore implements
  the SPI against RFC 8613 Appendix C.
