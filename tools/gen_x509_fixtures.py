"""Make certificate chains with OpenSSL and write them, with OpenSSL's own verdict on each, into a Kotlin test source.

Each case is a trust anchor, a chain as a peer would send it (end entity first), whether `openssl verify -x509_strict`
trusts it at the fixed time, and what kcoap's X509PathValidator has to answer: a CertificateRefusal, or nothing when it
trusts the chain. Where the two differ, kcoap is stricter on purpose, never the other way round; this script stops if
they do.

The keys are new on every run and are thrown away, so the output differs from run to run, but not in what it proves.
Needs OpenSSL 3.5 or later, for ML-DSA.

Usage: python3 -I gen_x509_fixtures.py <output.kt>
"""
import base64
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

output = Path(sys.argv[1])
NOW = datetime(2026, 12, 25, 2, 0, 0, tzinfo=timezone.utc)
FROM, UNTIL, ROOT_UNTIL = "20260101000000Z", "20360101000000Z", "20560101000000Z"

IDENTIFIERS = "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
ROOT = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
AUTHORITY = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n" + IDENTIFIERS
DEVICE = (
    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
    "extendedKeyUsage=clientAuth,serverAuth\nsubjectAltName=DNS:device.example,URI:urn:dev:mac:0024befffe804ff1\n"
) + IDENTIFIERS

work = Path(tempfile.mkdtemp(prefix="x509-fixtures-"))
count = 0


def openssl(*arguments: str, check: bool = True) -> subprocess.CompletedProcess:
    done = subprocess.run(["openssl", *arguments], capture_output=True, text=True)
    if check and done.returncode != 0:
        raise SystemExit(f"openssl {' '.join(arguments)}\n{done.stderr}")
    return done


def fresh(suffix: str) -> str:
    global count
    count += 1
    return str(work / f"{count}{suffix}")


class Key:
    def __init__(self, kind: str):
        self.kind, self.private, self.public = kind, fresh(".key"), fresh(".pub")
        options = ["-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{kind}"] if kind.startswith("P-") else ["-algorithm", kind]
        openssl("genpkey", *options, "-out", self.private)
        openssl("pkey", "-in", self.private, "-pubout", "-out", self.public)


class Certificate:
    """A certificate for `key` with `extensions`, issued by `issuer` (itself when there is none).

    A P-384 key signs with SHA-384 unless `digest` says otherwise. OpenSSL's own default is SHA-256 for every curve.
    """

    def __init__(self, name, key, extensions, issuer=None, start=FROM, end=UNTIL, digest=None):
        self.name, self.key, self.file = name, key, fresh(".pem")
        if digest is None and (issuer.key if issuer else key).kind == "P-384":
            digest = "sha384"
        config = fresh(".cnf")
        Path(config).write_text(f"[ext]\n{extensions}")
        by = ["-CA", issuer.file, "-CAkey", issuer.key.private, "-force_pubkey", key.public] if issuer else ["-key", key.private]
        openssl(
            "x509", "-new", "-subj", name, *by, "-extfile", config, "-extensions", "ext", "-not_before", start,
            "-not_after", end, *([f"-{digest}"] if digest else []), "-out", self.file,
        )

    @property
    def der(self) -> bytes:
        return base64.b64decode(re.sub("-----.*?-----|\\s", "", Path(self.file).read_text()))


class Altered:
    """`certificate` with one bit of its signature flipped."""

    def __init__(self, certificate):
        self.file = fresh(".pem")
        der = bytearray(certificate.der)
        der[-1] ^= 1
        self.der = bytes(der)
        body = base64.encodebytes(self.der).decode()
        Path(self.file).write_text(f"-----BEGIN CERTIFICATE-----\n{body}-----END CERTIFICATE-----\n")


def trusts(anchor, chain, host) -> bool:
    arguments = ["verify", "-x509_strict", "-attime", str(int(NOW.timestamp())), "-purpose", "sslserver", "-no-CAfile",
                 "-no-CApath", "-no-CAstore", "-verify_hostname", host, "-trusted", anchor.file]
    for certificate in chain[1:]:
        arguments += ["-untrusted", certificate.file]
    return openssl(*arguments, chain[0].file, check=False).returncode == 0


cases = []


def case(name, anchor, chain, refusal=None, openssl_trusts=None, host="device.example"):
    verdict = trusts(anchor, chain, host)
    expected = refusal is None if openssl_trusts is None else openssl_trusts
    if verdict != expected:
        raise SystemExit(f"{name}: OpenSSL says {verdict}, not {expected}")
    if refusal is None and not verdict:
        raise SystemExit(f"{name}: kcoap must not trust what OpenSSL refuses")
    cases.append((name, anchor, chain, verdict, refusal, host))


def world(root_kind, authority_kind, device_kind, **options):
    """A root, an authority below it and a device below that."""
    root = Certificate("/O=kcoap/CN=Fixture Root", Key(root_kind), options.get("root", ROOT), end=ROOT_UNTIL)
    authority = Certificate(
        "/O=kcoap/CN=Fixture Authority", Key(authority_kind), options.get("authority", AUTHORITY), root,
        digest=options.get("digest"),
    )
    device = Certificate("/CN=device", Key(device_kind), options.get("device", DEVICE), authority,
                         start=options.get("start", FROM), end=options.get("end", UNTIL))
    return root, authority, device


root, authority, device = world("P-256", "P-384", "P-256")
case("P-256, P-384 and P-256", root, [device, authority])
case("the trust anchor sent along", root, [device, authority, root])
case("without the authority", root, [device], "UNTRUSTED")
case("for another host", root, [device, authority], "IDENTITY", host="other.example")
case("an altered signature on the device", root, [Altered(device), authority], "SIGNATURE")
case("an altered signature on the authority", root, [device, Altered(authority)], "SIGNATURE")
case("another root of the same name", world("P-256", "P-256", "P-256")[0], [device, authority], "SIGNATURE")

direct = Certificate("/CN=device", Key("P-256"), DEVICE, root)
case("issued by the root", root, [direct])
case("an authority that is not needed", root, [direct, authority], "CHAIN", openssl_trusts=True)

r, a, d = world("ED25519", "ED25519", "ED25519")
case("Ed25519 throughout", r, [d, a])
r, a, d = world("P-384", "ED25519", "X25519", device=DEVICE.replace("digitalSignature", "keyAgreement"))
case("an X25519 key below Ed25519 and P-384", r, [d, a])
r, _, _ = world("ML-DSA-44", "P-256", "P-256")
case("ML-DSA-44", r, [Certificate("/CN=device", Key("ML-DSA-44"), DEVICE, r)])

r, a, d = world("P-256", "P-256", "P-256", end="20261225015959Z")
case("expired one second ago", r, [d, a], "VALIDITY")
r, a, d = world("P-256", "P-256", "P-256", start="20261225020001Z")
case("valid in one second", r, [d, a], "VALIDITY")
# Not one that ends at this very second: OpenSSL takes notAfter for the first second that is too late, against RFC 5280
# section 4.1.2.5, which includes it, and so does kcoap.
r, a, d = world("P-256", "P-256", "P-256", start="20261225020000Z", end="20261225020001Z")
case("valid from this second to the next", r, [d, a])

r, a, d = world("P-256", "P-256", "P-256", root=ROOT.replace("CA:TRUE", "CA:TRUE,pathlen:0"))
case("a root that allows no authority", r, [d, a], "CONSTRAINTS")
r, a, d = world("P-256", "P-256", "P-256", authority=AUTHORITY.replace("CA:TRUE", "CA:TRUE,pathlen:0"))
case("an authority that allows no other", r, [d, a])
below = Certificate("/CN=Below", Key("P-256"), AUTHORITY, a)
case("and another nevertheless", r, [Certificate("/CN=device", Key("P-256"), DEVICE, below), below, a], "CONSTRAINTS")
r, a, d = world("P-256", "P-256", "P-256", authority=AUTHORITY.replace("CA:TRUE", "CA:FALSE").replace("keyCertSign,", ""))
case("an issuer that is no authority", r, [d, a], "CONSTRAINTS")
r, a, d = world("P-256", "P-256", "P-256", authority=AUTHORITY.replace("keyCertSign,", ""))
case("an authority whose key signs no certificates", r, [d, a], "CONSTRAINTS")

r, a, d = world("P-256", "P-256", "P-256", device=DEVICE.replace(",serverAuth", ""))
case("a device that is no server", r, [d, a], "USAGE")
r, a, d = world("P-256", "P-256", "P-256", device=DEVICE + "1.2.3.4=critical,DER:0500\n")
case("an unknown critical extension", r, [d, a], "UNSUPPORTED")
r, a, d = world("P-256", "P-256", "P-256", device=DEVICE + "1.2.3.4=DER:0500\n")
case("an unknown extension", r, [d, a])
r, a, d = world("P-256", "P-256", "P-256", authority=AUTHORITY + "nameConstraints=critical,excluded;DNS:device.example\n")
case("a name that is excluded", r, [d, a], "UNSUPPORTED")
r, a, d = world("P-256", "P-256", "P-256", authority=AUTHORITY + "nameConstraints=critical,permitted;DNS:example\n")
case("a name that is permitted", r, [d, a], "UNSUPPORTED", openssl_trusts=True)
r, a, d = world("P-256", "P-256", "P-256", device=DEVICE + "certificatePolicies=1.2.3.4\n")
case("a policy", r, [d, a])

r, a, d = world("P-256", "P-256", "P-256", digest="sha384")
case("P-256 with SHA-384", r, [d, a], "UNSUPPORTED", openssl_trusts=True)
r, a, d = world("P-384", "P-256", "P-256", digest="sha256")
case("P-384 with SHA-256", r, [d, a], "UNSUPPORTED", openssl_trusts=True)
r, a, d = world("RSA", "P-256", "P-256")
rsa_device = Certificate("/CN=device", Key("RSA"), DEVICE, authority)
case("an RSA key", root, [rsa_device, authority], "UNREADABLE", openssl_trusts=True)
case("an RSA signature", authority, [Certificate("/CN=device", Key("P-256"), DEVICE, r)], "UNTRUSTED")


def constant(der: bytes, indent: str) -> str:
    text, width = der.hex(), 100
    lines = [text[i:i + width] for i in range(0, len(text), width)]
    # What continues an expression is indented once more, as scripts/lint wants it.
    return " +\n".join(f'{indent if i == 0 else indent + "    "}"{line}"' for i, line in enumerate(lines))


names, constants = {}, []


def reference(certificate) -> str:
    """The name of the constant of `certificate`; each is written once."""
    der = certificate.der
    if der not in names:
        names[der] = f"CERTIFICATE_{len(names) + 1}"
        constants.append(f"    private const val {names[der]} =\n{constant(der, '        ')}")
    return names[der]


entries = []
for name, anchor, chain, verdict, refusal, host in cases:
    certificates = ", ".join(reference(c) for c in chain)
    answer = f"CertificateRefusal.{refusal}" if refusal else "null"
    entries.append(
        f'        Case(\n            "{name}", {reference(anchor)}, listOf({certificates}),\n'
        f'            host = "{host}", isTrustedByOpenssl = {str(verdict).lower()}, refusal = {answer},\n        ),'
    )

version = " ".join(openssl("version").stdout.split()[:2])
separator = "\n"
output.write_text(f"""package dev.kcoap.crypto.x509

import dev.kcoap.crypto.CertificateRefusal

/**
 * Certificate chains made with {version} by tools/make-x509-fixtures.sh. Do not edit. The keys were thrown away.
 *
 * [CASES] says of each chain what `openssl verify -x509_strict` answered at 2026-12-25T02:00:00Z and what kcoap has to.
 */
@Suppress("LargeClass")
internal object OpensslFixtures {{
    /**
     * A [chain], end entity first, for the peer [host] under one trust [anchor], all in hex.
     *
     * @property refusal why kcoap refuses it; null when it trusts it.
     */
    class Case(
        val name: String,
        val anchor: String,
        val chain: List<String>,
        val host: String,
        val isTrustedByOpenssl: Boolean,
        val refusal: CertificateRefusal?,
    )

{(separator * 2).join(constants)}

    val CASES: List<Case> = listOf(
{separator.join(entries)}
    )
}}
""")
print(f"{len(cases)} cases, {len(names)} certificates, {output.stat().st_size} bytes")
