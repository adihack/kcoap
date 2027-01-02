# Security policy

kcoap implements message security (OSCORE, RFC 8613) and key exchange (EDHOC, RFC 9528), so a flaw in
it can expose the devices and services that rely on it. Thank you for reporting one privately.

## Supported versions

kcoap is before 1.0. Security fixes go to the latest release and to `main`; older releases do not get
fixes, so upgrade to the latest one.

| Version | Security fixes |
|---|---|
| `main` | yes |
| latest 0.x release | yes |
| older 0.x releases | no |

The latest release is 0.2.0-rc2. It is a release candidate of 0.2.0, on GitHub Packages and not on Maven Central
([how to add it](docs/getting-started.md#add-kcoap-to-a-build)).

**Do not use 0.1.0**, the version on Maven Central. 0.2.0-rc2 closes more than 40 weaknesses in it, which
[CHANGELOG.md](CHANGELOG.md) lists under "Security" of 0.2.0-rc1.

## How to report

**Do not report a vulnerability in a public issue, pull request or comment.**

1. **Preferred:** report it through GitHub's private vulnerability reporting:
   https://github.com/adihack/kcoap/security/advisories/new. Only the maintainer and you see the
   report, and the fix can be prepared in a private fork.
2. **Fallback:** email **adrian.soltys@seelso.net** with "kcoap security" in the subject. If you need an
   encrypted channel, say so in a first short email and we will agree on one.

## What to include

| Item | Examples |
|---|---|
| Affected module and version | `kcoap-oscore` 0.2.0-rc2, or the commit of `main` |
| Platform and crypto backend | JVM 21, Android API 26, iOS, Linux native, a browser, Node.js; `kcoap-crypto-default`, `kcoap-crypto-bc`, `kcoap-crypto-pq` or your own `CryptoBackend` |
| Transport | UDP, TCP, TLS or WebSocket, and the URI scheme |
| Security mode | no security; OSCORE with its AEAD and HKDF algorithms; EDHOC with its method, cipher suite and credential type; the EDHOC + OSCORE combined request |
| What an attacker can do | read, forge or replay messages, impersonate a peer, bypass an access policy, exhaust memory, crash the endpoint |
| How to reproduce | steps, a test or a small program; the RFC sections involved |
| Evidence | logs or a packet capture, **without keys**: remove private keys, OSCORE Master Secrets and Salts, and EDHOC secrets. kcoap does not log keys, but TRACE logs contain message bytes, and lines about requests without OSCORE contain their Uri-Path (in 0.1.0 those about protected requests too), so check every log first |
| Credit | how you want to be credited, or that you prefer not to be |

## What happens next

kcoap has one maintainer, so these are targets, not guarantees:

| Step | Target |
|---|---|
| Confirm receipt | within 5 working days |
| First assessment: confirmed or not, and how severe | within 14 days |
| Status updates until it is resolved | at least every 14 days |
| Fix released for a confirmed vulnerability | as soon as practical, within the embargo below |

There is no bug bounty.

## Coordinated disclosure

- **Embargo.** Please keep the vulnerability private for **90 days** from the report, or until a fixed
  release is published, whichever comes first. If a fix needs longer, for example because other
  implementations or a specification must change too, we agree on a new date together. If the
  vulnerability is exploited in the wild, the fix and the advisory may be published earlier.
- **Advisory.** A fixed vulnerability is published as a GitHub security advisory, with a CVE ID where
  one is warranted, and listed in [CHANGELOG.md](CHANGELOG.md).
- **Credit.** Reporters are credited in the advisory and in the changelog, unless they prefer not to
  be.
- **Other implementations and specifications.** If the problem also affects other implementations,
  such as libcoap or libedhoc, or comes from an RFC itself, we coordinate with their maintainers or the
  responsible IETF working group, with your agreement.

## Scope

### In scope

Protocol and crypto handling in the published modules:

- CoAP message parsing and the endpoint
- Block-wise transfers, Q-Block and Observe
- OSCORE protection, verification, replay protection and sequence numbers
- EDHOC handshakes, credentials and key derivation
- the parsing and validation of certificates, tokens (CWT) and COSE messages
- the EDHOC to OSCORE glue
- access policies and response verification
- the crypto backends
- how the transports handle untrusted input, and which peers `coaps+tcp` accepts (TLS on the JVM and Android)
- resource exhaustion or amplification that a remote peer can cause

A weakness in the CI workflows or the release process should be reported privately too.

### Out of scope

- the interop harness in `interop/` and the samples in `samples/`
- vulnerabilities in dependencies themselves: report them upstream, and tell us if kcoap's use of a
  dependency makes them exploitable ([below](#vulnerabilities-in-the-libraries-kcoap-uses))
- attacks that need control of the device, its keys or its storage
- features documented as not implemented yet in [RFC compliance](docs/rfc-compliance.md), such as DTLS,
  TLS for `coaps+tcp` on Apple and Linux targets, and revocation checks for certificates and tokens. A way their absence
  makes a deployment unsafe that the documentation does not warn about is in scope.

## Vulnerabilities in the libraries kcoap uses

**How kcoap learns of one.** The workflow [Known vulnerabilities](.github/workflows/vulnerabilities.yml) runs every
day. It resolves every library that an application gets with a kcoap module, on every target, and looks each version
up in the [OSV database](https://osv.dev), which has GitHub's advisories. That covers Bouncy Castle, ktor,
cryptography-kotlin, kotlinx and the Kotlin standard library. OpenSSL needs a way of its own: it is a static library
inside cryptography-kotlin's klib for Linux, so no database connects it with kcoap. The workflow reads the version out
of that binary and compares it with [what the OpenSSL project publishes](https://github.com/openssl/release-metadata)
about each CVE. It fails until every vulnerability it found is dealt with, one way or the other:

| | What happens |
|---|---|
| kcoap reaches the vulnerable code | It is a vulnerability of kcoap: a fix as above, with an advisory. If the library has a fixed version, kcoap releases with it; if not, kcoap stops calling the code, for example by leaving that algorithm to its own implementation in common code or by no longer offering it |
| it does not | The reason goes into [`gradle/accepted-vulnerabilities.txt`](gradle/accepted-vulnerabilities.txt), in a pull request, for this version of the library only. The next regular release brings the library's newer version |
| nobody knows yet | It counts as reached |

There is one exception, [ES384 on Linux native](#not-fixed-es384-signatures-on-linux-native): kcoap reaches that code
and still calls it.

The targets for the first assessment are the ones [above](#what-happens-next), counted from the day the workflow fails.

**What an application can do before kcoap releases:**

- **Bouncy Castle** (`kcoap-crypto-bc`, on the JVM) and every other library on the JVM is an ordinary dependency: ask
  for the fixed version in your own build, and Gradle and Maven take it.
- **OpenSSL** (`kcoap-crypto-default`, on `linuxX64` and `linuxArm64`) is linked into your executable, so updating the
  system's OpenSSL changes nothing, though the one in your executable reads the system's `openssl.cnf`
  ([kcoap-crypto-default](kcoap-crypto-default/README.md)). A fixed one comes with a new version of cryptography-kotlin,
  which you can ask for in your own build too, and takes a new build of your executable. In December 2026 its newest
  release, 0.6.0, has OpenSSL 3.6.0. The OpenSSL project lists 61 CVEs for that version and scanners will show them. The
  file above says of each why it was accepted. kcoap reaches the code of one of them
  ([ES384](#not-fixed-es384-signatures-on-linux-native)). It asks OpenSSL for hashes, HMAC, AES, ChaCha20-Poly1305 and
  keys on the curves of EDHOC and OSCORE, never for certificates, CMS, PKCS#12 or TLS. If your application itself calls
  OpenSSL or cryptography-kotlin, look at them again for your use.

On Apple platforms, Android, JDKs and browsers the cryptography is the platform's, and its updates come with the
platform.

### Not fixed: ES384 signatures on Linux native

**What it is.** When a Linux native program (`linuxX64`, `linuxArm64`) with `kcoap-crypto-default` signs with a P-384
key, the time that takes depends slightly on a secret number, a new one for each signature. Whoever can time very many
signatures very exactly may learn enough about those numbers to compute the private key. This is
[CVE-2026-54872](https://openssl-library.org/news/secadv/20260929.txt), which the OpenSSL project rates as Low: the
difference is very small and takes a large number of measurements. Nobody has measured it for kcoap.

OpenSSL's advisory says that P-384 is not affected, because OpenSSL has separate code for that curve. That code is an
option of OpenSSL's build, and the OpenSSL inside kcoap's Linux programs is built without it. So P-384 runs through the
general code that the CVE is about.

| Affected | Not affected |
|---|---|
| Signing with ES384 on Linux native: in EDHOC with cipher suite 24 and a P-384 key that signs, and in your own calls of `CryptoBackend.sign` | ES256 and EdDSA, and so EDHOC with cipher suites 0 to 6; ML-DSA in suite -24; verifying signatures; OSCORE; every other platform, where kcoap does not use this OpenSSL |

Key agreement on P-384 runs through the same code. OpenSSL names only signatures as affected.

**What to do.** If somebody could time your program's signatures that well, for example from the same machine or the
same network, give the program a P-256 or Ed25519 key instead of a P-384 one.

**Why kcoap keeps ES384.** Without it, a Linux program could not sign for a peer that accepts only P-384 keys, and the
leak is very small. The fix is OpenSSL 3.6.5: kcoap takes it as soon as a release of cryptography-kotlin has it, and
this section goes away then.

## Security design

There was no independent security audit of kcoap so far. What a server's operator has to decide, such as who may use a
resource and where OSCORE's sequence numbers live, is in [Running a server](docs/operating.md#before-the-first-client).
The design is written down here:

- [ADR 0008](docs/adr/0008-fail-closed-message-security.md): message security fails closed. Servers
  check an access policy before any processing, and clients act only on verified responses.
- [ADR 0019](docs/adr/0019-revocation.md): what revoking a peer ends, and how fast.
- [ADR 0021](docs/adr/0021-fresh-requests.md): which requests a server asks to repeat with Echo before it acts.
- [ADR 0023](docs/adr/0023-web-origins.md): web pages may use a WebSocket server only from its own origin or a
  listed one. Without that check any page could, also when the server is bound to 127.0.0.1.
- [ADR 0029](docs/adr/0029-cwt-credentials.md): how a token is validated, and what an access policy may believe of it.
- [Architecture: layers](docs/architecture.md#layers): the two kinds of security (OSCORE end to end,
  DTLS and TLS hop by hop), where authorization sits and which identity each layer reports.
- [ADR 0018](docs/adr/0018-tls-from-the-platform.md): TLS comes from the platform, not from kcoap.
- [Architecture: DTLS](docs/architecture.md#dtls): the channel-security plan, implemented last.
- [Code style: errors](docs/code-style.md#errors) and [logging](docs/code-style.md#logging): no secrets
  in exceptions or logs, constant-time comparison of tags.
