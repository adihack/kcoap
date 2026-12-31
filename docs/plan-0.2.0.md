# What 0.2.0 does, and what is left

0.2.0 makes what 0.1.0 shipped hold up against hostile, slow and broken peers. It began on 2026-12-24 with a review of
0.1.0 that found more than 90 defects, although the tests covered 98.7 % of the lines: most sat where no test went, on
real sockets of native targets, with peers that stop reading, and with input that parses but makes no sense. The
[changelog](../CHANGELOG.md) says what changed for users, and the [roadmap](roadmap.md) what comes after 0.2.0. This page
explains the names of the work packages, which the [checklist](checklist.md) and the [decision records](adr/README.md)
use, and lists what is left before the release.

## Work packages, all merged

| Package | What it did |
|---|---|
| **V2-A** One failure boundary | A callback's own timeout, a transport's cancellation or a malformed option ends one exchange, not a server or a loop |
| **V2-B** Real sockets on every target | A receive loop of kcoap's own on native targets, IPv6 zones, port reuse, name lookups off the caller's thread |
| **V2-C** Strict CBOR and COSE | Bounded memory, a strict mode for what is hashed or signed, checks of COSE keys ([ADR 0017](adr/0017-own-cbor.md)) |
| **V2-D** Gates that mean something | Coverage floors per module, interop that fails instead of skipping, a nightly run, a release that can be run again |
| **V2-E** Connections against stalling, flooding and vanishing peers | Limits for writes, signals, handlers and idle time on TCP, TLS and WebSockets |
| **V2-F** Block-wise and Observe | No endless or mixed-up transfers; observations that survive a failed download and always deregister |
| **V2-G** Honest cryptography | OSCORE at every message size, capabilities proven by use, keys checked on import, cases of Project Wycheproof |
| **V2-H** URIs | Dot segments, strict decoding, `CoapUri.resolve`, encoded links in `/.well-known/core` |
| **V2-I** EDHOC and OSCORE sessions that end cleanly | A combined request that always completes, error messages from the Initiator, keys wiped, an address check under load |
| **V2-J** TLS from the platform | `coaps+tcp` as client and server on the JVM and Android, in place of ktor-network-tls ([ADR 0018](adr/0018-tls-from-the-platform.md)) |
| **V2-K** Revocation | Observations end with their context or permission; a bound on contexts from EDHOC ([ADR 0019](adr/0019-revocation.md)) |
| **V2-L** Response cache | In the client, off by default, and 2.03 from the server ([ADR 0020](adr/0020-response-cache.md)) |
| **V2-M** Freshness | Resources that ask for a fresh request before they act ([ADR 0021](adr/0021-fresh-requests.md)) |
| **V2-N** Fuzzing a running client and server | On virtual time in every build, and longer every night |
| **V2-O** to **V2-R** | What the reviews of the packages above found: errors of JavaScript itself, Android's TLS provider, limits per WebSocket engine, links that end or stall at the wrong moment, EDHOC with a short request timeout |

Codes such as CR-3 or CO-7 in the decision records are findings of that review, which is not in the repository.

## To production level

Added on 2026-12-25. The aim is evidence rather than features: what the library promises is shown on real platforms,
under load and against peers that somebody else wrote.

| Package | What it is about | State |
|---|---|---|
| **P1** Real platforms | Android emulators from API level 26 to 36, the browser modules in real browsers, both in CI | merged |
| **P2** Load | A soak over real sockets with a small heap, benchmarks, [numbers for operators](performance.md) | merged |
| **P3** Independent peers | EDHOC over CoAP against aiocoap and Californium, the OSCORE test specification, a bad network | merged |
| **P4** Open CoAP requirements | Content-Format on FETCH and PATCH, Echo per security association, No-Response, URIs, deregistration, the RFCs' example messages | merged |
| **P5** Open OSCORE and EDHOC requirements | Outer Block-wise ([ADR 0022](adr/0022-outer-blocks.md)), connection identifiers, algorithms of keys, replaced contexts | merged |
| **P6** X.509 path validation | A validator in common code for the profile of RFC 7925 §4.4 | merged |
| **P7** CI and operations | Lint, CodeQL, known vulnerabilities, provenance, [a guide for operators](operating.md) | merged |
| **P8** Deeper tests | Stress on real threads, fuzzing of what was not fuzzed, published vectors, changes to the code that a test must notice | merged |
| **API** | What a review of the public API asks for | merged |
| **Review** | The packages V2-K to V2-R read together, and what that found fixed | merged |
| **Unstable tests** | Why some tests failed once in a while: five faults of the library in connections that end | merged |
| **ktor 3.6.3** | The update from 3.6.1, and what the documents say about ktor checked again | merged |
| **Cross-reviews** | Security, the transports and the CoAP core read once more, and what that found fixed | merged |

## Before the release

- One CI run of the release's commit without a failure, cross-tests included.
- The ABI dumps compared with those of `v0.1.0`, and a migration note in the changelog for every line that is gone.
  Done on 2026-12-25; a later change of the dumps needs the same.
- A release candidate, since the release workflow changed and has not run yet
  ([before you tag](releasing.md#before-you-tag)).

## Not in 0.2.0

The [roadmap](roadmap.md#next) has these: CoAP proxies and multicast, post-quantum algorithms on every target, packages
for Swift and npm, `linuxArm64`, and DTLS, which comes last. Protected signaling (RFC 8613 §4.3) is left out
([ADR 0027](adr/0027-oscore-rederivation.md)). One point stands here only: a forged message_3 that seems to come from
the client's address ends the client's EDHOC session. Going on would need a change of the Responder's state machine for
little gain, since the client can run EDHOC again.
