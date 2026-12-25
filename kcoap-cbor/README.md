# kcoap-cbor

CBOR (RFC 8949) for the protocols in kcoap: a small value model (`CborValue`), a streaming
`CborWriter` that always produces preferred, definite-length encodings, and a `CborReader` for
structures and CBOR sequences (RFC 8742) such as EDHOC messages.

- Deterministic output: shortest argument encodings, definite lengths, map entries in the given
  order. `CborMap.sortedDeterministically()` sorts the keys of the map and of every map in it
  (RFC 8949 §4.2.1) when a protocol needs that.
- Checked input: indefinite lengths, floats, reserved encodings, invalid UTF-8, truncation and nesting
  beyond a limit are rejected with `CborException`, which carries the byte offset. It is a `KcoapException`
  (kcoap-common), the root of every protocol's exception in kcoap; COSE (kcoap-cose) throws it too. Its
  message names types, lengths and at most an integer, and never quotes a peer's strings.
- Strict input on request: `CborStrictness.STRICT` also refuses encodings longer than needed (§4.1) and maps
  that repeat a key (§5.6), and `DETERMINISTIC` keys out of order (§4.2.1). The default accepts them, so an
  application can read what other encoders write. kcoap's own protocols read with `STRICT`.
- Bounded cost: an item is checked to its end before a value is built, and skipping or slicing one builds
  nothing, so refused input costs no memory, except about 40 bytes per map key while a strict mode compares them.
  Accepted input costs up to about 50 bytes per byte as values (both measured on a 64-bit JVM, the second for arrays
  of the smallest items); `maxItems` bounds both for input from a peer that is not authenticated yet.
- `CborReader.readEncodedItem()` returns an item's exact received bytes, for transcript hashes.

Floats are deliberately unsupported: no CoAP, OSCORE, EDHOC or COSE structure here uses them. For an application's own
payloads use kotlinx-serialization-cbor; [ADR 0017](../docs/adr/0017-own-cbor.md) says why kcoap does not.

Vectors: RFC 8949 Appendix A, every example: those in the subset both ways (`CborTest`), the floats, indefinite
lengths and integers beyond the Long range as refused (`Rfc8949RejectedExamplesTest`), and all of Appendix F, the
encodings that are not well-formed. `CborStrictnessTest` covers the strict modes, the limits, and that strict decoding
and encoding give the same bytes back; `CborAllocationTest` (JVM) measures what 1 MiB of hostile input allocates.
