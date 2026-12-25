# 0022. Outer Blocks are put together below message security

Date: 2026-12-25. Status: accepted. Checklist rows oscore-2, oscore-7 and edhoc-oscore-4.

## Context

A proxy that has no security context sees an OSCORE message as a request to "/" with an opaque payload, and may cut it
into blocks like any other (RFC 8613 §4.1.3.4.2). Its Block options are Outer: neither encrypted nor protected. Whoever
receives them "SHALL first process this option according to [RFC7959]", up to MAX_UNFRAGMENTED_SIZE, and decrypt only the
whole. RFC 9668 §3.3.2 step 0 asks the same of a server that looks for message_3. Without it a request through such a
proxy cannot work at all. With it a server keeps bytes for senders it cannot authenticate, and the RFC warns that "a proxy
can maliciously inject block fragments indefinitely" (§4.1.3.4.2).

## Decision

- **In the CoAP stack, below message security**, on both sides: `OuterBlocks` on the server, `OuterBlockResponse` on the
  client. The stack has the tokens, the clock, the limits of the link and the end of a session, and can answer one block
  or ask for the next. Message security sees whole messages only, so its SPI does not change, and EDHOC's decorator finds
  message_3 in the whole payload.
- **Only a message with the OSCORE option and a Block option takes this way.** Any other request costs one look at its
  options, and only on a server with message security.
- **MAX_UNFRAGMENTED_SIZE is `CoapEndpointConfig.maxUnfragmentedSize`**, 65 535 bytes by default, which is what
  AES-CCM-16-64-128 can encrypt. It bounds what is put together, and also what the endpoint sends in one protected
  message: more goes in Inner Blocks (§4.1.3.4.1), and message_3 goes alone (RFC 9668 §3.2.2 step 3.1).
- **What belongs together: the sender, the method and every option of the cache key**, where the OSCORE option is one of
  them (RFC 8613 §2). It names the Sender ID and the Partial IV, which no two requests of a context share. So blocks of
  two requests never meet in one message, although all look alike to the proxy, with or without the Request-Tag that
  §4.1.3.4.2 suggests to proxies.
- **Bounds for what comes without authentication.** The size above, and only for bytes that came: Size1 reserves nothing.
  `CoapServerConfig.maxConcurrentTransfers` messages, each for EXCHANGE_LIFETIME after its last block, by the eviction
  rules of the other transfers. The places are *apart* from those of Inner Block-wise: a flood without a key ends other
  fragmented messages at most, never the upload of a client that was verified. For the same reason the uploads to public
  resources, such as the one for EDHOC, have places apart when nothing verified their clients.
- **Fragments fill no deduplication cache.** A block that comes twice changes nothing, so it is answered again instead of
  being remembered, and the entries stay for requests that need them.
- **The answers tell nothing.** 2.31, 4.08 and 4.13 go out before anything looks for the context, so they are the same for
  a known and an unknown Sender ID. A sender hears only about its own blocks. They are not protected, have Max-Age 0 like
  the errors of §8.2, and the client's security layer takes none of them for an answer (ADR 0008).
- **A stray block ends nothing.** A block out of sequence gets 4.08 and the message stays; the same first block again
  is a repetition, not a new start. A different first block starts over, as RFC 7959 §2.5 has it.
- **Responses: the server cuts what a proxy asks for in blocks**, after protecting it once, and keeps the ciphertext for the
  later blocks. A request for a later block has the Partial IV of the first, so it must not reach the replay window: it
  is answered from what is kept, or with 4.08. Errors without protection are never kept.
- **The client asks for the rest of a response with the request it sent**, the same options and a new token (RFC 7959
  §2.4, §2.7). It protects nothing again: a new Partial IV would be a new request. One response is put together per
  exchange, the newest wins, and what does not fit is dropped like a response that does not verify, so a forged one
  ends no request that the real one could still answer.

## Alternatives considered

- **In the OSCORE layer.** Its SPI turns one message into another. It would need ways to answer a block, to send
  requests, a clock and the end of sessions, and every decorator, such as EDHOC's, would have to run after it.
- **Looking up the `kid` first, and refusing a fragment without a context.** It would keep strangers from filling the
  places. But a `kid` goes over the wire in the clear, so a flood just uses a real one; the refusal would tell which IDs
  exist before a message is there to verify; and the first request of EDHOC + OSCORE has no context yet.
- **One cache with Inner Block-wise.** Less code, but strangers would evict the uploads of verified clients.
- **A bound on the total time of one message.** Slow links need long, and with a bound per peer and in total an attacker
  gains nothing by being slow that it does not have by starting anew.

## Consequences

- Whoever can forge the address of the proxy and knows the OSCORE option can put a block of its own into a message. The
  message does not decrypt, and that one request fails; an attacker on the path has easier ways.
- With the defaults, strangers can make a server hold 64 messages of 64 KiB, about 4 MiB in all. A device sets
  `maxUnfragmentedSize` and `maxConcurrentTransfers` to what it has.
- A notification to an observer that registered with Outer Block2 goes whole, although RFC 7959 §2.6 would have the server
  keep to the size: a proxy that registers knows its own link.
- A Block option next to the OSCORE option is taken for a proxy's. An application's own `ClientMessageSecurity` that sets
  the OSCORE option must therefore put the Block options inside, as RFC 8613 has it (Class E).
- Outer Q-Block (RFC 9177) is not understood; a proxy that uses it gets 4.02 and falls back.
- The tests: `OuterBlocksTest` and `OuterBlockResponseTest` for the rules, `OscoreOuterBlockTest` and
  `CombinedOuterBlockTest` with real keys through a proxy made of kcoap's client and server without security, and the
  libcoap tests of kcoap-edhoc-oscore for a proxy that is not ours.
