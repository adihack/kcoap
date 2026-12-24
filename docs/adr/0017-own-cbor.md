# 0017. kcoap reads and writes its protocols' CBOR itself

Date: 2026-12-24. Status: accepted. Findings CR-3 and CR-8 of the 0.2.0 review; checklist rows foundations-1 and
foundations-2.

## Context

Kotlin has a CBOR library, kotlinx-serialization-cbor, and kcoap has kcoap-cbor, a reader, a writer and a value model of
its own on the standard library. Nothing said why, so it looked like a shortcut. This record compares the two for what
kcoap does with CBOR: it never maps an application's classes, it parses and hashes the structures of EDHOC (RFC 9528)
and COSE (RFC 9052), and writes those of OSCORE (RFC 8613).

The library was read at release 1.13.0 (2026-11-11), the current one on this record's date, in its sources; it was not
run.

| What the protocols need | kotlinx-serialization-cbor 1.13.0 |
|---|---|
| Items of a CBOR sequence one by one: every EDHOC message is one (RFC 9528 §2, RFC 8742) | No. `decodeFromByteArray` refuses bytes after the first item, and the parser is internal |
| The exact received bytes of an item: transcript hashes, CRED_x and ID_CRED_x are computed over them (RFC 9528 §3.5.2) | No access to them |
| To see the type of an item before reading it: connection and credential identifiers are an integer or a byte string (§3.3.2) | No. `CborDecoder` exposes the configuration only |
| Arrays and maps of mixed types, with unknown labels kept: header maps, ERR_INFO, claims | Classes of a known shape only. There is no value tree |
| Integer map keys, and tags | Yes: `@CborLabel`, `@KeyTags`, `@ValueTags`, `@ObjectTags` |
| Deterministic encoding (RFC 8949 §4.2.1) | In part. `useDefiniteLengthEncoding` and `CoseCompliant` write definite lengths; map keys stay in declaration order (issues 2784, 3021) |
| To refuse what is not deterministic or repeats a key (RFC 9528 §9.8, RFC 9052 §9) | No. It accepts longer heads than needed, indefinite lengths and repeated keys, of which the last wins (issue 2662, pull request 2681) |
| No silent change of a value | No. Invalid UTF-8 is replaced, integers from 2^63 on turn negative, an empty map reads as null (issue 2848) |
| Where in a message an error is | The text of a `SerializationException`, without an offset |
| A stable API under a security library | `Cbor`, `CborBuilder`, `CborEncoder` and `CborDecoder` are `@ExperimentalSerializationApi` |
| Core modules that depend on the standard library only ([third-party.md](../third-party.md)) | Adds serialization-core and the compiler plugin to every module that declares a serializable type |

None of this is a defect for what the library is made for, turning an application's classes into CBOR and back.

## Decision

- **kcoap-cbor stays, for kcoap's own protocols.** Put in front of the library, an item splitter that keeps bytes and
  offsets, a strictness check and a value tree would be most of kcoap-cbor, and the library would add an experimental
  API below them.
- **It is held to what a parser of unauthenticated input needs.** The reader checks an item to its end before it builds
  a value, so refused input costs no memory; `maxItems` bounds what accepted input costs. `CborStrictness` refuses
  encodings longer than needed and repeated keys. It is a choice of the caller, lenient by default, and EDHOC's
  messages, credentials and COSE keys all make it. RFC 9052 §9 forbids processing a repeated label; refusing encodings
  that are not deterministic is what RFC 9528 §9.8 recommends. Unsorted keys are accepted there, because ID_CRED_x and
  credentials are authenticated in the encoding they arrive in.
- **Floating-point values stay unsupported**, in the reader, the writer and the value model. No structure of CoAP,
  OSCORE or EDHOC has one. Of what kcoap reads, only a NumericDate may be one, such as the claim `exp` (RFC 8392 §2),
  and a claims set with a fraction of a second there is refused with an error that says so. Supporting floats would mean
  their shortest forms and the choice of a NaN (RFC 8949 §4.2.2), key equality across precisions (§5.6.1), and Kotlin/JS,
  where a `Float` is a `Double` at run time: code and tests for values no protocol sends.
- **Applications use kotlinx-serialization-cbor for their own payloads.** kcoap-cbor is public because EDHOC's and
  COSE's types show its values, not as a general CBOR library. The [guide](../guide-client-server.md#cbor-payloads)
  says so.

## What would change this

A stable tree model in the library that keeps, or can give back, the exact bytes and the position of each item, reads an
item from the middle of a buffer, and can refuse longer heads and repeated keys. One is being written: `CborElement`
(issue 2975), on the branch `cbor-element-dev`, last updated on 2026-12-21 and neither in 1.13.0 nor on the `dev`
branch. As of that day it is marked unstable, keeps a map's entries in a Kotlin `Map`, so a repeated key is gone before
anyone can see it, and has no positions. Look again when it is released. A protocol of kcoap that carries floats would
reopen that part alone.

## Consequences

- About 800 lines, comments included, are kcoap's to keep correct. RFC 8949's Appendices A and F, fuzzing, round trips
  in the strict mode, and a test of what hostile input allocates guard them, and the RFC 9529 traces and the libedhoc
  interop use them from end to end.
- An application that uses both has two CBOR implementations on its classpath. The library is a 76 KB jar on the JVM
  and a 91 KB klib for JavaScript; its core is there already for every application with ktor or cryptography-kotlin.
  The difference in a finished bundle was not measured.
- A CCS that another tool wrote with longer heads than needed is refused when it is loaded, not only when a peer sends
  it.
