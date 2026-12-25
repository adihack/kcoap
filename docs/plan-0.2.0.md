<!--
  Plan for 0.2.0, written on 2026-12-24 from a review of commit af3871c: six area reviewers, then three
  verifiers who tried to refute every finding. Status: every package is merged; the open points are under "Done when".
-->

# kcoap 0.2.0: plan

0.2.0 makes what 0.1.0 shipped hold up against hostile, slow and broken peers, removes the shortcuts taken because
of ktor, closes the small open MUSTs, and adds three features that build on them: a TLS stack of the platform's own,
a response cache, and freshness checks for requests that act on something.

## Where 0.1.0 stands

| What | Measured at `af3871c` |
|---|---|
| JVM tests, interop included | 1727 run, 0 failed, 1 skipped (it needs a browser) |
| Coverage of those tests | 98.7 % of lines, 89.6 % of branches |
| What the build enforces | 90 % of lines, nothing on branches |
| Review findings | 90: 88 confirmed, 1 refuted, 1 uncertain, and 5 more found while verifying; some were reported twice |

High coverage did not find these defects. Most sit where no test went: real sockets on native targets, a peer that
stops reading, and hostile input that parses but makes no sense. So 0.2.0 adds those kinds of tests first and raises
the floors second.

## Two questions the owner asked

**Shortcuts in the ktor transports.** Yes, and they go in 0.2.0:

| Shortcut | Effect | Package |
|---|---|---|
| ktor's native UDP receive loop used as it is | One empty datagram from anyone closes the endpoint on Linux native and Apple | V2-B |
| ktor's close, without a limit or a forced end | A peer that does not read keeps its socket and memory for ever | V2-E |
| ktor's unlimited WebSocket frame queues and frame size | No back-pressure; a frame header alone can allocate up to 2 GiB | V2-E |
| Name lookup on the caller's thread, one address tried on the JVM | Blocked threads, and `coap://` host names that do not resolve at all | V2-B |
| ktor-network-tls for `coaps+tcp` | TLS 1.2 only, no ALPN, no client certificates, no server, swallowed read errors | V2-J |

**Why kcoap has its own CBOR.** kotlinx-serialization-cbor maps CBOR to classes. EDHOC needs what it does not
offer: messages that are CBOR sequences read item by item, the exact bytes received (they are hashed and
authenticated), a choice between an integer and a byte string by looking at the next item, refusal of duplicate and
non-deterministic encodings, and byte offsets in errors. It is the right choice for applications' own payloads.
kcoap's reader was not finished, though: it could be made to allocate far more than it was sent, and it had no strict
mode. V2-C fixes both and records the decision in ADR 0017.

## Work packages

The *Findings* column names what the review found, by area and number: TR transports, CR encodings and cryptography,
CO CoAP semantics, ST the CoAP stack, SEC message security, TC tests and CI, M1 and M2 what the verifiers found on
top, and XR and XS what the reviews of the merged packages found. "ST-1, 6, 7" means ST-1, ST-6 and ST-7. The reviews
themselves are not in the repository, and the SEC numbers are not those of the earlier review that the checklist
cites.

| Package | Content | Findings | Checklist rows |
|---|---|---|---|
| **V2-A** One failure boundary (merged) | A callback's own timeout or a transport's cancellation no longer silences a server or ends a loop; malformed options in requests and responses end in an answer or a `CoapException` | ST-1, 6, 7, 13, 14; TR-13; CO-1, 2; CR-14 | coap-core-4 |
| **V2-B** Real sockets on every target (merged) | Own receive loop on native, scope IDs, port reuse, DNS off the caller's thread, a ready `EndpointResolver`; transport tests on native targets with awkward peers | TR-1, 7, 8, 12, 14, 15; TC-1, 6; M1-2 | kmp-9, coap-core-5 |
| **V2-C** Strict CBOR and COSE (merged) | No tree to skip an item, bounded allocation, strict mode in the four consumers, COSE_Key checks, ADR 0017 | CR-3, 7, 8, 10, 11; M1-3 | foundations-1, foundations-2 |
| **V2-D** Gates that mean something (merged) | Floors for lines and branches per module, interop that fails instead of skipping, a nightly soak, a release workflow that can be run again and has minimal rights | TC-3, 4, 5, 7, 8, 9, 12, 14, 15 | testing-cicd-1, 3, 5, x4, x7 |
| **V2-E** Connections against stalling, flooding and vanishing peers (merged) | Bounded signaling, a write-stall limit, forced close, accept retry, orderly shutdown, a share of handlers per connection, eviction of idle connections, WebSocket limits | TR-2 to 6, 9, 10, 11; ST-2, 3, 4, 9, 15; TC-2, 10, 13; M1-1, M2-1 | coap-core-20 |
| **V2-F** Block-wise and Observe on the client, Block-wise on the server (merged) | No endless or corrupted downloads, FETCH bodies in the keys, If-None-Match, No-Response, observations that survive one failed download and always deregister. Left out: a request that waits for no response (CO-11) | CO-3 to 6, 8, 11, 13, 15; ST-5, 8, 10, 11, 12; TC-11; M2-2 | coap-core-12, 14, 15 |
| **V2-G** Honest cryptography (merged) | OSCORE at every message size, capability answers proven by use, causes kept, key import checked, Wycheproof subsets | CR-1, 2, 4, 5, 6, 12, 13, 15; SEC-3 | foundations-4, foundations-x6 |
| **V2-H** URIs (merged with V2-G) | Dot segments, strict decoding, `CoapUri.resolve`, encoded links in `/.well-known/core`. CO-12, that a request names its URI's authority when a resolver sends it elsewhere, came with V2-O, but not yet for WebSockets | CO-12, 14 | coap-core-5 |
| **V2-I** EDHOC and OSCORE sessions that end cleanly (merged) | A combined request that always completes, EDHOC errors from the Initiator, C_R = C_I, keys wiped on every path, an address check under load, exhausted contexts | SEC-1, 4, 5, 6, 8, 11, 12, 13 | edhoc-6, edhoc-oscore-2, 4, 5, 6, x2, x4; oscore-4 |
| **V2-J** TLS from the platform (JSSE) (merged) | `KtorTlsConnector` on `SSLEngine`: TLS 1.2 and 1.3, ALPN `coap`, client certificates; a `coaps+tcp` listener; ktor-network-tls goes; TCP connections that close for good; ADR 0018 | TR-10; the transport's half of TR-4 and TR-5 | coap-core-x9, testing-cicd-3 |
| **V2-K** Revocation (merged) | Observations end when their context or permission does, notifications follow Accept, a bounded context repository, no protected paths in logs, ADR 0019 | CO-7, 9, 10; SEC-2, 7, 9 | coap-core-11, oscore-x6, architecture-3, edhoc-oscore-x5 |
| **V2-L** Response cache and ETag validation (merged) | `CoapClientConfig.responseCache` (RFC 7252 §5.6), with the responses of each security context apart; 2.03 from the server; ADR 0020 | — | coap-core-6, coap-core-x2 |
| **V2-M** Freshness (merged) | Resources that ask for a fresh Echo before they act (RFC 9175 §2.3), ADR 0021 | — | coap-core-16 |
| **V2-N** Fuzzing a running client and server (merged), and higher floors (done) | Mutated messages against whole endpoints on virtual time, and a nightly job for it that has not run on GitHub yet; the eleven defects that the fuzzer and the review of its fixes found are fixed, one of them by V2-M; two were new since 0.1.0. Open: the floors raised to what the release reaches | — | testing-cicd-1, testing-cicd-2, testing-cicd-x4; coap-core-4, 11 to 14, 20, x3; edhoc-x2; architecture-3 |
| **V2-O** What the reviews of the merged packages found (merged) | Errors of JavaScript itself held at the failure boundaries, the authority of a URI that a resolver maps elsewhere, unusable credentials answered as untrusted ones, the spelling of link-local peers, waits on native sockets | XR-1, 2, 3, 5, 11; the rest of CO-12 | coap-core-5, 20; oscore-1; edhoc-3; kmp-7, 9; architecture-3 |
| **V2-P** TLS on Android's provider, WebSocket clients per engine (merged) | `coaps+tcp` on Conscrypt, the limits each ktor client engine takes, a connector whose client is closed | XS-7 to 11 | coap-core-x9, coap-core-20 |
| **V2-Q** Links that end or stall at the wrong moment (merged) | Observers, idle Pings, refusals and closing on a connection that ends or stalls meanwhile. Left open: a peer that always takes less than about 17 KB/s can still be dropped (XS-2) | XS-1 to 4 | coap-core-11, 20, x3 |
| **V2-R** EDHOC's combined request with a short request timeout (merged) | message_3 and the requests that wait for it get the time they need, and the examples destroy their session | XS-5, 6, 12, 13, 14 | edhoc-oscore-4, edhoc-oscore-x4, coap-core-x3 |

Order: A to D, then E to H, then I to K, then L to N. V2-O to V2-R were opened when the merged second wave had been
reviewed. Two packages in one wave never own the same files, and each is reviewed by someone who did not write it.

## To production level

Added on 2026-12-25, when the packages above were merged. Nobody uses 0.1.0 yet, so this part may change the public API
without regard to it. The aim is evidence rather than features: what the library promises is shown on real platforms,
under load and against peers that somebody else wrote.

| Package | Content | Checklist rows |
|---|---|---|
| **Review** | The packages V2-K to V2-R read together, by server path, client path, attacker, API and RFC sentence; what is confirmed gets fixed | all |
| **P1** Real platforms | The library's behaviour on Android emulators from API level 26 to 36, TLS on Conscrypt above all; the browser modules in a real browser; both in CI | kmp-1, 4, 9, x4 |
| **P2** Load | A soak over real sockets with a small heap, benchmarks, numbers for operators | kmp-6 |
| **P3** Independent peers | EDHOC over CoAP and the combined request against an implementation other than kcoap's; libcoap on a bad network | edhoc-oscore-7, testing-cicd-x1, x2 |
| **P4** Open CoAP requirements | Content-Format on FETCH and PATCH, Echo kept per security association, No-Response, URIs, deregistration | coap-core-5, 11, 14, 15, 16, 20 |
| **P5** Open OSCORE and EDHOC requirements | Outer Block-wise, also ahead of a combined request; connection identifiers, algorithms of keys, replaced contexts | oscore-2, 7, edhoc-6, edhoc-oscore-1, 4, 5, x2, x5, foundations-2 |
| **P6** X.509 path validation | A validator in common code for the profile of RFC 7925 §4.4, so that certificates are safe without code of one's own | foundations-x4, edhoc-3 |
| **P7** CI and operations | Static analysis, supply chain, an operator's guide | architecture-x2, x7, testing-cicd-x4, x6, kmp-x6 |
| **P8** Deeper tests | Stress on real threads, fuzzing of what is not fuzzed, properties, mutants that must not survive | architecture-x6, testing-cicd-2, edhoc-x2, foundations-4, x6 |
| **API** | What the review of the public API asks for, before it stays stable up to 1.0 | architecture-4, x3 |

## Not in 0.2.0

- **Outer Block-wise for OSCORE** (SEC-10, oscore-2) and protected signaling (oscore-6, which RFC 8613 §4.3 makes
  optional): kcoap fails closed today; both come with proxying (coap-core-7).
- **X.509 path validation** (E2), **post-quantum on every target** (E3), **JS and Apple packages** (PL-4, E4),
  **Android emulator runs** (PL-2): next in the [roadmap](roadmap.md). The last three need machines or decisions this
  release does not have.
- **AES-CCM batching on WebCrypto** (CR-9): the plan asks for a browser benchmark first (E8).
- **More targets** (`linuxArm64`, E5): each adds files to a Maven Central namespace that is over its free limit.
- **Tolerating forged message_3** (SEC-14): it needs a change of the Responder's state machine for little gain.
- **DTLS**: last, as decided.

## Done when

- Every package is merged with its notes in the CHANGELOG and the checklist. **Done.**
- `scripts/test unit`, `interop` and `coverage` pass, with interop in strict mode. **Done** at `95f1b30` on Linux: 9055
  unit tests on the JVM, Linux native, Node.js and Wasm, and 2666 JVM tests with interop, none failed. Eight are
  skipped: seven long fuzz runs, which passed on their own, and one that needs a browser. The Apple targets were only
  compiled, and nothing ran on an Android device; CI has to show the first.
- Coverage is above 0.1.0's in lines and branches, and the floors hold it there. **Done**: 98.73 % of lines (98.72 %)
  and 91.67 % of branches (89.59 %), with floors of 98 % and 91 %.
- The ABI dump diff since `v0.1.0` matches the CHANGELOG: **done**. Each behaviour change has a migration note: open,
  checked by names only.
