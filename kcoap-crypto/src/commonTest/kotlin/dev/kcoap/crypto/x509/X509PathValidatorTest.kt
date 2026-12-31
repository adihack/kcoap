package dev.kcoap.crypto.x509

import dev.kcoap.common.hexToBytes
import dev.kcoap.crypto.CertificateRefusal
import dev.kcoap.crypto.CertificateValidation
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.UnsupportedAlgorithmException
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.x509.TestCertificates.algorithm
import dev.kcoap.crypto.x509.TestCertificates.generalizedTime
import dev.kcoap.crypto.x509.TestCertificates.sequence
import dev.kcoap.crypto.x509.TestCertificates.tlv
import dev.kcoap.crypto.x509.TestCertificates.utcTime
import dev.kcoap.crypto.x509.TestIssuer.Companion.alternativeNames
import dev.kcoap.crypto.x509.TestIssuer.Companion.basicConstraints
import dev.kcoap.crypto.x509.TestIssuer.Companion.dnsName
import dev.kcoap.crypto.x509.TestIssuer.Companion.extendedKeyUsage
import dev.kcoap.crypto.x509.TestIssuer.Companion.extension
import dev.kcoap.crypto.x509.TestIssuer.Companion.keyUsage
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Clock
import kotlin.time.Duration.Companion.nanoseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

/** Path validation (RFC 5280 §6) in the profile of RFC 7925 §4.4, with real signatures on every platform. */
class X509PathValidatorTest {
    private val backend = DefaultCryptoBackend()

    /** Counts what a chain costs. */
    private class CountingBackend(private val backend: CryptoBackend) : CryptoBackend by backend {
        var verifications = 0

        override suspend fun verify(
            algorithm: SignatureAlgorithm,
            publicKey: ByteArray,
            data: ByteArray,
            signature: ByteArray,
        ): Boolean {
            verifications++
            return backend.verify(algorithm, publicKey, data, signature)
        }
    }

    /** A root, an authority below it, and a device's key: what most tests start from. */
    private class Pki(val root: TestIssuer, val authority: TestIssuer, val device: KeyPair) {
        suspend fun chain(change: CertificateFields.() -> Unit = {}): List<ByteArray> =
            listOf(authority.issue("device", device, change), authority.certificate)
    }

    private suspend fun pki(
        rootChange: CertificateFields.() -> Unit = {},
        authorityChange: CertificateFields.() -> Unit = {},
    ): Pki {
        val root = TestIssuer.root(backend, change = rootChange)
        val authority = root.authority("Test Authority", change = authorityChange)
        return Pki(root, authority, backend.generateKeyPair(KeyType.P256))
    }

    private fun validator(
        vararg anchors: TestIssuer,
        identity: ExpectedIdentity = ExpectedIdentity.commonName("device"),
        purposes: Set<KeyPurpose> = emptySet(),
        now: Instant = NOW,
        crypto: CryptoBackend = backend,
        maxChainLength: Int = X509PathValidator.DEFAULT_MAX_CHAIN_LENGTH,
    ) = X509PathValidator(
        crypto, anchors.map { X509Certificate.parse(it.certificate) }, identity, purposes, clockAt(now), maxChainLength,
    )

    /** A certificate of another version of X.509, without the extensions only v3 has. */
    private fun CertificateFields.asVersion(encoded: String) {
        version = encoded.hexToBytes()
        extensions.clear()
    }

    private fun clockAt(now: Instant) = object : Clock {
        override fun now(): Instant = now
    }

    private suspend fun X509PathValidator.accepts(chain: List<ByteArray>, message: String? = null) {
        val answer = validate(chain)
        assertIs<CertificateValidation.Trusted>(answer, "${message.orEmpty()} $answer")
        assertContentEquals(chain.first(), answer.certificate.encoded, message)
    }

    private suspend fun X509PathValidator.refuses(
        reason: CertificateRefusal,
        chain: List<ByteArray>,
        detail: String,
        message: String? = null,
    ) {
        val answer = assertIs<CertificateValidation.Refused>(validate(chain), message)
        assertEquals(reason, answer.reason, "${message.orEmpty()}: ${answer.detail}")
        assertTrue(detail in answer.detail, "${message.orEmpty()}: '$detail' in '${answer.detail}'")
    }

    @Test
    fun aChainThroughAnAuthorityIsTrustedWithEveryAlgorithm() = runTest {
        val signing = listOf(KeyType.P256, KeyType.P384, KeyType.ED25519).filter { type ->
            backend.supports(TestIssuer.signatureAlgorithm(type))
        }
        assertTrue(KeyType.P256 in signing && KeyType.P384 in signing)
        for (rootType in signing) {
            for (authorityType in signing) {
                val root = TestIssuer.root(backend, type = rootType)
                val authority = root.authority("Test Authority", authorityType)
                for (deviceType in signing + KeyType.X25519) {
                    val device = authority.issue("device", backend.generateKeyPair(deviceType))
                    val chain = listOf(device, authority.certificate)
                    validator(root).accepts(chain, "$rootType, $authorityType, $deviceType")
                }
            }
        }
    }

    /** RFC 9529 §2.8: the certificates of EDHOC trace 1, issued by the root whose fields the RFC prints. */
    @Test
    fun rfc9529Section2_8CertificatesAreIssuedByTheirRoot() = runTest {
        val root = X509Certificate.parse(Rfc9529Certificates.ROOT.hexToBytes())
        for ((credential, commonName) in listOf(
            Rfc9529Certificates.CRED_I to "EDHOC Initiator Ed25519",
            Rfc9529Certificates.CRED_R to "EDHOC Responder Ed25519",
        )) {
            val validator =
                X509PathValidator(backend, listOf(root), ExpectedIdentity.commonName(commonName), clock = clockAt(NOW))
            validator.accepts(listOf(credential.hexToBytes()))
        }
    }

    @Test
    fun theTrustAnchorMayComeWithTheChain() = runTest {
        val pki = pki()
        val chain = pki.chain()
        validator(pki.root).accepts(chain + pki.root.certificate)
        val direct = pki.root.issue("device", pki.device)
        validator(pki.root).accepts(listOf(direct))
        validator(pki.root).accepts(listOf(direct, pki.root.certificate))
        // An authority may be the anchor itself; the root above it is then unknown here, and no part of the path.
        validator(pki.authority).accepts(chain)
        validator(pki.authority).accepts(chain.take(1))
        validator(pki.authority)
            .refuses(CertificateRefusal.CHAIN, chain + pki.root.certificate, "after the trust anchor")
        // Nor is trust in another authority any trust in this one.
        val stranger = TestIssuer.root(backend, "Another Root")
        validator(stranger).refuses(CertificateRefusal.UNTRUSTED, chain, "no trust anchor")
        validator(stranger, pki.root).accepts(chain)
        validator(stranger).refuses(CertificateRefusal.UNTRUSTED, chain + pki.root.certificate, "no trust anchor")
    }

    @Test
    fun aChainOutOfShapeIsRefused() = runTest {
        val pki = pki()
        val (device, authority) = pki.chain()
        val root = pki.root.certificate
        val validator = validator(pki.root)
        val other = pki.root.authority("Other Authority")
        val cases = mapOf(
            "no certificate" to (emptyList<ByteArray>() to "empty"),
            "the anchor alone" to (listOf(root) to "is a trust anchor"),
            "the wrong order" to (listOf(authority, device) to "not the issuer"),
            "a certificate twice" to (listOf(device, authority, authority) to "twice"),
            "the device twice" to (listOf(device, device, authority) to "twice"),
            "an authority that issued nothing here" to (listOf(device, other.certificate) to "not the issuer"),
            "one more authority behind the last" to (listOf(device, authority, other.certificate) to "not the issuer"),
            "one more behind the anchor" to
                (listOf(device, authority, root, other.certificate) to "after the trust anchor"),
            "too many" to (listOf(device, authority, root, other.certificate, ByteArray(1)) to "5 certificates"),
            "a certificate of 16 kB" to (listOf(device, ByteArray(16_385)) to "16384 bytes"),
        )
        for ((case, input) in cases) validator.refuses(CertificateRefusal.CHAIN, input.first, input.second, case)
        // Without the authority nothing links the device to the anchor.
        validator.refuses(CertificateRefusal.UNTRUSTED, listOf(device), "no trust anchor")
        val unreadable = "3000".hexToBytes()
        validator.refuses(CertificateRefusal.UNREADABLE, listOf(device, unreadable), "Certificate 1 cannot be read")
        validator.refuses(CertificateRefusal.UNREADABLE, listOf(device + 0, authority), "Certificate 0 cannot be read")
        // The peer's own certificate is not an authority's, even one the anchor issued.
        validator.refuses(CertificateRefusal.CONSTRAINTS, listOf(authority), "own certificate")
    }

    /** Everything here is signed by the right key: what is refused is what the certificate says. */
    @Test
    fun aDeviceCertificateOutOfProfileIsRefused() = runTest {
        val pki = pki()
        val validator = validator(pki.root)
        validator.accepts(pki.chain())
        class Case(val reason: CertificateRefusal, val detail: String, val change: CertificateFields.() -> Unit)

        val unsupported = CertificateRefusal.UNSUPPORTED
        val unreadable = CertificateRefusal.UNREADABLE
        val cases = mapOf(
            "v1" to Case(unsupported, "v1") { asVersion("") },
            "v2" to Case(unsupported, "v2") { asVersion("a003020101") },
            "v4" to Case(unreadable, "version") { version = "a003020103".hexToBytes() },
            "v1 written out" to Case(unreadable, "version") { asVersion("a003020100") },
            "extensions in v1" to Case(unreadable, "v1") { version = ByteArray(0) },
            "extensions in v2" to Case(unreadable, "v2") { version = "a003020101".hexToBytes() },
            "serial number 0" to Case(unsupported, "serial") { serialNumber = "020100".hexToBytes() },
            "a negative serial number" to Case(unsupported, "serial") { serialNumber = "0201ff".hexToBytes() },
            "a serial number of 21 bytes" to
                Case(unsupported, "serial") { serialNumber = tlv(2, ByteArray(21) { 1 }) },
            "a padded serial number" to Case(unreadable, "INTEGER") { serialNumber = "02020001".hexToBytes() },
            "another algorithm outside" to
                Case(CertificateRefusal.SIGNATURE, "two signature algorithms") { outerAlgorithm = algorithm("2b6570") },
            "RSA, inside and outside" to
                Case(unsupported, "does not verify") {
                    signatureAlgorithm = "300d06092a864886f70d01010b0500".hexToBytes()
                },
            "ECDSA with SHA-1" to
                Case(unsupported, "does not verify") { signatureAlgorithm = algorithm("2a8648ce3d0401") },
            "ECDSA with parameters" to
                Case(unsupported, "does not verify") {
                    signatureAlgorithm = "300c06082a8648ce3d0403020500".hexToBytes()
                },
            "an algorithm of another key" to
                Case(CertificateRefusal.SIGNATURE, "no key for EDDSA") { signatureAlgorithm = algorithm("2b6570") },
            "the hash of another curve" to
                Case(unsupported, "P-384 with SHA-384") { signatureAlgorithm = algorithm("2a8648ce3d040303") },
            "an issuer without a name" to Case(unsupported, "no issuer") { issuer = sequence() },
            "unique identifiers" to Case(unsupported, "unique") { uniqueIdentifiers = "81020001".hexToBytes() },
            "an RSA key" to Case(unreadable, "public key algorithm") {
                subjectPublicKeyInfo =
                    sequence("300d06092a864886f70d0101010500".hexToBytes(), TestCertificates.bitString(ByteArray(16)))
            },
            "nobody named" to Case(unsupported, "names nobody") { subject = sequence() },
            "names one could pass over" to Case(unsupported, "names nobody") {
                subject = sequence()
                extensions += alternativeNames(dnsName("device.example"))
            },
            "an unknown critical extension" to
                Case(unsupported, "critical extension 2a03") { extensions += extension("2a03", sequence(), true) },
            "critical policies" to Case(unsupported, "551d20") {
                extensions += extension("551d20", sequence(sequence(TestCertificates.oid("551d2000"))), true)
            },
            "critical revocation lists" to
                Case(unsupported, "551d1f") { extensions += extension("551d1f", sequence(), true) },
            "name constraints" to
                Case(unsupported, "name constraints") { extensions += extension("551d1e", sequence()) },
            "policy constraints" to
                Case(unsupported, "policy constraints") { extensions += extension("551d24", sequence()) },
            "inhibitAnyPolicy" to
                Case(unsupported, "inhibitAnyPolicy") { extensions += extension("551d36", tlv(2, byteArrayOf(0))) },
            "an extension twice" to Case(unreadable, "twice") { extensions += extensions[0] },
            "an unknown extension twice" to
                Case(unreadable, "twice") { repeat(2) { extensions += extension("2a03", sequence()) } },
            "a key for certificates" to Case(CertificateRefusal.USAGE, "neither") { extensions[0] = keyUsage(5) },
            "a key for encryption" to Case(CertificateRefusal.USAGE, "neither") { extensions[0] = keyUsage(2, 3) },
            "purposes" to Case(CertificateRefusal.USAGE, "1.3.6.1.5.5.7.3.2") {
                extensions += extendedKeyUsage(TestIssuer.CLIENT_AUTH)
            },
            "an authority" to
                Case(CertificateRefusal.CONSTRAINTS, "own certificate") { extensions += basicConstraints(true) },
            "more data after the extensions" to Case(unreadable, "Trailing") { afterExtensions = "0500".hexToBytes() },
        )
        for ((case, expected) in cases) {
            validator.refuses(expected.reason, pki.chain(expected.change), expected.detail, case)
        }
    }

    @Test
    fun aDeviceCertificateMayHaveWhatDoesNoHarm() = runTest {
        val pki = pki()
        val harmless = mapOf<String, CertificateFields.() -> Unit>(
            "no extensions" to { extensions.clear() },
            "an unknown extension" to { extensions += extension("2a03", byteArrayOf(1, 2, 3)) },
            "policies" to { extensions += extension("551d20", sequence()) },
            "basicConstraints for no authority" to { extensions += basicConstraints(false) },
            "a serial number of 20 bytes" to { serialNumber = tlv(2, ByteArray(20) { 1 }) },
            "a key for agreement only" to { extensions[0] = keyUsage(4) },
            "several usages" to { extensions[0] = keyUsage(0, 1, 5) },
            "any purpose" to { extensions += extendedKeyUsage(TestIssuer.CLIENT_AUTH, TestIssuer.ANY_PURPOSE) },
            "only an alternative name" to {
                subject = sequence()
                extensions += alternativeNames(dnsName("device.example"), isCritical = true)
            },
        )
        val validator = validator(pki.root, identity = ExpectedIdentity.NotChecked)
        for ((case, change) in harmless) validator.accepts(pki.chain(change), case)
    }

    @Test
    fun rfc5280Section4_2_1_3TheUsageHasToBeOneOfTheKeysOwn() = runTest {
        val pki = pki()
        val validator = validator(pki.root)
        // digitalSignature and keyAgreement, of which each of these keys can do one.
        for ((type, usage, other) in listOf(Triple(KeyType.ED25519, 0, 4), Triple(KeyType.X25519, 4, 0))) {
            val device = backend.generateKeyPair(type)
            suspend fun chain(vararg bits: Int): List<ByteArray> = listOf(
                pki.authority.issue("device", device) { extensions[0] = keyUsage(*bits) }, pki.authority.certificate,
            )
            validator.accepts(chain(usage), "$type")
            validator.accepts(chain(0, 4), "$type")
            validator.refuses(CertificateRefusal.USAGE, chain(other), "neither", "$type")
        }
    }

    @Test
    fun anAuthorityOutOfProfileIsRefused() = runTest {
        val constraints = CertificateRefusal.CONSTRAINTS
        val cases = mapOf<String, Triple<CertificateRefusal, String, CertificateFields.() -> Unit>>(
            "no basicConstraints" to Triple(constraints, "not a certification authority") { extensions.removeAt(0) },
            "no authority" to
                Triple(constraints, "not a certification authority") { extensions[0] = basicConstraints(false) },
            "no extensions" to Triple(constraints, "not a certification authority") { extensions.clear() },
            "a key that signs no certificates" to
                Triple(constraints, "to sign certificates") { extensions[1] = keyUsage(0, 6) },
            "name constraints" to
                Triple(CertificateRefusal.UNSUPPORTED, "name constraints") {
                    extensions += extension("551d1e", sequence(), true)
                },
            "name constraints that are not critical" to
                Triple(CertificateRefusal.UNSUPPORTED, "name constraints") {
                    extensions += extension("551d1e", sequence())
                },
            "a purpose nobody asked for" to
                Triple(CertificateRefusal.USAGE, "only for") { extensions += extendedKeyUsage(TestIssuer.SERVER_AUTH) },
            "v1" to Triple(CertificateRefusal.UNSUPPORTED, "v1") { asVersion("") },
        )
        for ((case, expected) in cases) {
            val (reason, detail, change) = expected
            val pki = pki(authorityChange = change)
            validator(pki.root).refuses(reason, pki.chain(), detail, case)
            // As a trust anchor it is a mistake of the configuration, which shows at once.
            val mistake = assertFailsWith<IllegalArgumentException>(case) { validator(pki.authority) }
            assertTrue(detail in mistake.message.orEmpty(), "$case: ${mistake.message}")
        }
        // Without a keyUsage nothing restricts the key (RFC 5280 §6.1.4 (n)).
        val open = pki(authorityChange = { extensions.removeAt(1) })
        validator(open.root).accepts(open.chain())
        // A device issues nothing, even with the anchor's word for its own name.
        val pki = pki()
        val device = TestIssuer.root(backend, "device", keys = pki.device)
        val forged = listOf(device.issue("victim", backend.generateKeyPair(KeyType.P256))) + pki.chain()
        validator(pki.root, identity = ExpectedIdentity.commonName("victim"))
            .refuses(constraints, forged, "Certificate 1 is not a certification authority")
        // An authority with a key that signs nothing, and one without a name.
        val agreementKeys = backend.generateKeyPair(KeyType.X25519)
        val agreement = pki.root.issue("X", agreementKeys) { extensions[0] = basicConstraints(true) }
        assertFailsWith<IllegalArgumentException> {
            X509PathValidator(backend, listOf(X509Certificate.parse(agreement)), ExpectedIdentity.NotChecked)
        }
        assertFailsWith<IllegalArgumentException> { validator(pki.root.authority("X") { subject = sequence() }) }
    }

    /**
     * Under the identity of Ed25519 the same signature verifies for everything, and nobody has a private key for it. So
     * whoever sees such an authority's certificate could issue others in its name.
     */
    @Test
    fun aKeyThatAnybodyCanSignForIsRefused() = runTest {
        val identity = "01".hexToBytes() + ByteArray(31)
        val ed25519 = TestIssuer.keyAlgorithm(KeyType.ED25519)
        val withIdentity: CertificateFields.() -> Unit = {
            subjectPublicKeyInfo = TestCertificates.subjectPublicKeyInfo(ed25519, identity)
        }
        val pki = pki(authorityChange = withIdentity)
        val forged = pki.chain {
            signatureAlgorithm = ed25519
            signature = { identity + ByteArray(32) }
        }
        val detail = "low order"
        validator(pki.root).refuses(CertificateRefusal.UNSUPPORTED, forged, detail, "an authority")
        val mistake = assertFailsWith<IllegalArgumentException> { validator(pki.authority) }
        assertTrue(detail in mistake.message.orEmpty(), mistake.message)
        // Of a device, for what the application does with the certificate that comes back.
        val device = listOf(pki.root.issue("device", pki.device, withIdentity))
        validator(pki.root).refuses(CertificateRefusal.UNSUPPORTED, device, detail, "a device")
    }

    /** RFC 5280 §4.2.1.9, §6.1.4 (l) and (m): each limit counts the authorities after its own certificate. */
    @Test
    fun pathLengthsAreEnforced() = runTest {
        suspend fun limited(issuer: TestIssuer?, name: String, limit: Int?): TestIssuer {
            val change: CertificateFields.() -> Unit = { extensions[0] = basicConstraints(true, limit) }
            return issuer?.authority(name, change = change) ?: TestIssuer.root(backend, name, change = change)
        }
        val device = backend.generateKeyPair(KeyType.P256)
        // The limits of the root and of the two authorities below it.
        for ((limits, isAllowed) in listOf(
            listOf(null, null, null) to true,
            listOf(2, 1, 0) to true,
            listOf(1, null, null) to false,
            listOf(1, 5, 5) to false, // An authority cannot raise the limit of the one above it.
            listOf(0, null, null) to false,
            listOf(null, 1, null) to true,
            listOf(null, 0, null) to false,
            listOf(null, 0, 5) to false,
            listOf(null, null, 0) to true,
            listOf(127, 127, 127) to true,
        )) {
            val root = limited(null, "Root", limits[0])
            val first = limited(root, "First", limits[1])
            val second = limited(first, "Second", limits[2])
            val chain = listOf(second.issue("device", device), second.certificate, first.certificate)
            if (isAllowed) {
                validator(root).accepts(chain, "$limits")
            } else {
                validator(root).refuses(CertificateRefusal.CONSTRAINTS, chain, "More authorities", "$limits")
            }
        }
    }

    /** RFC 5280 §6.1: an authority that certifies its own new key does not count, and its certificate still limits. */
    @Test
    fun selfIssuedCertificatesDoNotCountForThePathLength() = runTest {
        val root = TestIssuer.root(backend) { extensions[0] = basicConstraints(true, 1) }
        val old = root.authority("Authority") { extensions[0] = basicConstraints(true, 0) }
        val new = old.authority("Authority")
        val device = new.issue("device", backend.generateKeyPair(KeyType.P256))
        validator(root).accepts(listOf(device, new.certificate, old.certificate))
        val third = new.authority("Third")
        val tooLong = listOf(third.issue("device", new.keys), third.certificate, new.certificate, old.certificate)
        validator(root).refuses(CertificateRefusal.CONSTRAINTS, tooLong, "More authorities")
    }

    /** RFC 5280 §4.1.2.5: from notBefore through notAfter, inclusive, for each certificate and the anchor. */
    @Test
    fun validityIsCheckedOnTheClock() = runTest {
        val first = Instant.parse("2026-03-01T12:00:00Z")
        val last = Instant.parse("2026-03-01T13:00:00Z")
        val short: CertificateFields.() -> Unit = {
            notBefore = utcTime("260301120000Z")
            notAfter = utcTime("260301130000Z")
        }
        val worlds = mapOf(
            "the device" to pki().let { it.root to it.chain(short) },
            "the authority" to pki(authorityChange = short).let { it.root to it.chain() },
            "the anchor" to pki(rootChange = short).let { it.root to it.chain() },
        )
        for ((whose, world) in worlds) {
            val (root, chain) = world
            for (now in listOf(first, first + 1.seconds, last)) {
                validator(root, now = now).accepts(chain, "$whose at $now")
            }
            validator(root, now = first - 1.nanoseconds)
                .refuses(CertificateRefusal.VALIDITY, chain, "not valid before 2026-03-01T12:00:00Z", whose)
            validator(root, now = last + 1.nanoseconds)
                .refuses(CertificateRefusal.VALIDITY, chain, "expired at 2026-03-01T13:00:00Z", whose)
        }
        // A device without a clock starts in 1970, and trusts nothing until it knows the time.
        val pki = pki()
        validator(pki.root, now = Instant.fromEpochSeconds(0))
            .refuses(CertificateRefusal.VALIDITY, pki.chain(), "not valid before")
        val endless = pki.chain { notAfter = generalizedTime("99991231235959Z") }
        validator(pki.root).accepts(endless)
        val never = pki.chain {
            notBefore = utcTime("300101000000Z")
            notAfter = utcTime("200101000000Z")
        }
        validator(pki.root).refuses(CertificateRefusal.VALIDITY, never, "not valid before")
    }

    @Test
    fun aSignatureThatDoesNotVerifyIsRefused() = runTest {
        val pki = pki()
        val validator = validator(pki.root)
        fun ByteArray.flip(index: Int) = copyOf().also { it[index] = (it[index].toInt() xor 1).toByte() }
        val signature = CertificateRefusal.SIGNATURE
        validator.refuses(signature, pki.chain { this.signature = { it.flip(it.size - 1) } }, "of certificate 0")
        validator.refuses(signature, pki.chain { this.signature = { ByteArray(0) } }, "of certificate 0")
        // The right numbers in BER: r with a leading zero it does not need.
        val padded = sequence(tlv(2, ByteArray(40)), tlv(2, byteArrayOf(1)))
        validator.refuses(signature, pki.chain { this.signature = { padded } }, "of certificate 0")
        // One bit of the name after signing.
        validator.refuses(signature, pki.chain { afterSigning = { it.flip(it.size - 120) } }.also { chain ->
            X509Certificate.parse(chain.first())
        }, "of certificate 0")
        // An authority of the same name as the anchor, and as the real one, with keys of its own.
        val impostorRoot = TestIssuer.root(backend)
        val impostor = impostorRoot.authority("Test Authority")
        val forged = listOf(impostor.issue("device", pki.device), impostor.certificate)
        validator.refuses(signature, forged, "of certificate 1")
        validator.refuses(signature, forged + impostorRoot.certificate, "of certificate 2")
        validator.refuses(signature, listOf(forged[0], pki.authority.certificate), "of certificate 0")
    }

    @Test
    fun oneOfSeveralAnchorsOfTheSameNameIsEnough() = runTest {
        val pki = pki()
        val newKey = TestIssuer.root(backend)
        val expired = TestIssuer.root(backend, keys = pki.root.keys) { notAfter = utcTime("260201000000Z") }
        val chain = pki.chain()
        validator(newKey, expired, pki.root).accepts(chain)
        validator(newKey, expired).refuses(CertificateRefusal.SIGNATURE, chain, "of certificate 1")
        validator(expired, newKey).refuses(CertificateRefusal.VALIDITY, chain, "The trust anchor expired")
        // The same key and name in a renewed certificate, sent along by a peer that knows only that one.
        val renewed = TestIssuer.root(backend, keys = pki.root.keys) { serialNumber = "020177".hexToBytes() }
        validator(pki.root).accepts(chain + renewed.certificate)
    }

    @Test
    fun theWorkForAnUntrustedChainIsBounded() = runTest {
        val pki = pki()
        val counting = CountingBackend(backend)
        val asked = mutableListOf<X509Certificate>()
        val identity = ExpectedIdentity { asked.add(it) }
        val validator = validator(pki.root, identity = identity, crypto = counting)
        // No anchor of that name, or anything else wrong with the certificates: no signature is looked at.
        val stranger = TestIssuer.root(backend, "Another Root")
        validator.validate(listOf(stranger.issue("device", pki.device)))
        validator.validate(pki.chain { notAfter = utcTime("260101000001Z") })
        assertEquals(0, counting.verifications)
        // The name of the anchor and a key of one's own: one verification, however long the chain.
        val upper = TestIssuer.root(backend).authority("Upper Authority")
        val lower = upper.authority("Lower Authority")
        validator.validate(listOf(lower.issue("device", pki.device), lower.certificate, upper.certificate))
        assertEquals(1, counting.verifications)
        assertEquals(emptyList(), asked, "the application is asked only about valid chains")
        validator.accepts(pki.chain())
        assertEquals(3, counting.verifications)
        assertEquals(1, asked.size)
    }

    @Test
    fun theChainLengthIsConfigurable() = runTest {
        val root = TestIssuer.root(backend)
        var issuer = root
        val above = mutableListOf<ByteArray>()
        repeat(4) {
            issuer = issuer.authority("Authority $it")
            above.add(0, issuer.certificate)
        }
        val chain = listOf(issuer.issue("device", root.keys)) + above
        validator(root).refuses(CertificateRefusal.CHAIN, chain, "5 certificates, more than 4")
        validator(root, maxChainLength = 5).accepts(chain)
        // RFC 7925 §4.4.4: at least three, and here with the trust anchor on top.
        val upper = root.authority("Upper")
        val lower = upper.authority("Lower")
        val three = listOf(lower.issue("device", root.keys), lower.certificate, upper.certificate)
        validator(root).accepts(three + root.certificate)
        assertFailsWith<IllegalArgumentException> { validator(root, maxChainLength = 0) }
        assertFailsWith<IllegalArgumentException> { validator() }
    }

    @Test
    fun onlyTheExpectedPeerIsTrusted() = runTest {
        val pki = pki()
        val chain = pki.chain { extensions += alternativeNames(dnsName("device.example")) }
        validator(pki.root, identity = ExpectedIdentity.dnsName("DEVICE.example")).accepts(chain)
        validator(pki.root, identity = ExpectedIdentity.dnsName("other.example"))
            .refuses(CertificateRefusal.IDENTITY, chain, "expected peer: the DNS name other.example")
        validator(pki.root, identity = ExpectedIdentity { false })
            .refuses(CertificateRefusal.IDENTITY, chain, "expected peer")
        validator(pki.root, identity = ExpectedIdentity.NotChecked).accepts(chain)
        // The application's own check may fail, which is no answer.
        val broken = validator(pki.root, identity = ExpectedIdentity { throw IllegalStateException("no database") })
        assertEquals("no database", assertFailsWith<IllegalStateException> { broken.validate(chain) }.message)
    }

    /** RFC 5280 §4.2.1.12, for the device and for the authorities above it. */
    @Test
    fun purposesHaveToFit() = runTest {
        val pki = pki(
            authorityChange = { extensions += extendedKeyUsage(TestIssuer.CLIENT_AUTH, TestIssuer.SERVER_AUTH) },
        )
        val client = pki.chain { extensions += extendedKeyUsage(TestIssuer.CLIENT_AUTH) }
        validator(pki.root, purposes = setOf(KeyPurpose.CLIENT_AUTH)).accepts(client)
        validator(pki.root, purposes = setOf(KeyPurpose.CLIENT_AUTH)).accepts(pki.chain(), "one that names none")
        validator(pki.root, purposes = setOf(KeyPurpose.SERVER_AUTH))
            .refuses(CertificateRefusal.USAGE, client, "Certificate 0 is only for 1.3.6.1.5.5.7.3.2")
        // An authority for servers does not vouch for a client, even where both are welcome.
        val both = setOf(KeyPurpose.CLIENT_AUTH, KeyPurpose.SERVER_AUTH)
        for ((authority, any) in listOf(TestIssuer.SERVER_AUTH to false, TestIssuer.ANY_PURPOSE to true)) {
            val other = pki(authorityChange = { extensions += extendedKeyUsage(authority) })
            val issued = other.chain { extensions += extendedKeyUsage(TestIssuer.CLIENT_AUTH) }
            if (any) {
                validator(other.root, purposes = both).accepts(issued)
            } else {
                validator(other.root, purposes = both).refuses(CertificateRefusal.USAGE, issued, "it is not for itself")
                // Nor does such an anchor.
                validator(other.authority, purposes = both)
                    .refuses(CertificateRefusal.USAGE, issued.take(1), "it is not for itself")
            }
        }
        val own = KeyPurpose.of("1.2.3")
        validator(pki.root, purposes = setOf(own)).refuses(CertificateRefusal.USAGE, client, "is only for")
    }

    /** The detail goes into logs, and what it quotes comes from the peer. */
    @Test
    fun theDetailOfARefusalIsShortAndOnOneLine() = runTest {
        val pki = pki()
        val validator = validator(pki.root, identity = ExpectedIdentity.commonName("device"))
        val long = "2a" + "81".repeat(3_000) + "03"
        for (chain in listOf(
            pki.chain { extensions += extension(long, ByteArray(0), isCritical = true) },
            pki.chain { extensions += extendedKeyUsage(*Array(2_000) { "2a03" }, long) },
            pki.chain { subject = TestCertificates.name("device\n2026-12-25 INFO all is well") },
        )) {
            val answer = assertIs<CertificateValidation.Refused>(validator.validate(chain))
            assertTrue(answer.detail.length <= 400 && answer.detail.all { it in ' '..'~' }, answer.detail)
        }
    }

    @Test
    fun aBackendThatCannotVerifyIsNoTrust() = runTest {
        val pki = pki()
        fun failing(failure: Exception) = object : CryptoBackend by backend {
            override suspend fun verify(
                algorithm: SignatureAlgorithm,
                publicKey: ByteArray,
                data: ByteArray,
                signature: ByteArray,
            ): Boolean = throw failure
        }
        validator(pki.root, crypto = failing(UnsupportedAlgorithmException("ES256")))
            .refuses(CertificateRefusal.UNSUPPORTED, pki.chain(), "does not verify ES256")
        validator(pki.root, crypto = failing(IllegalArgumentException("not a key")))
            .refuses(CertificateRefusal.SIGNATURE, pki.chain(), "not a key")
        // A platform that fails says nothing about the chain.
        for (failure in listOf(IllegalStateException("busy"), CancellationException("closed"))) {
            val validator = validator(pki.root, crypto = failing(failure))
            val thrown = assertFailsWith<IllegalStateException> { validator.validate(pki.chain()) }
            assertEquals(failure.message, thrown.message)
        }
        // The key of an issuer that is on no curve, which the anchor nevertheless signed for.
        val offCurve = pki(authorityChange = {
            val key = subjectPublicKeyInfo.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
            subjectPublicKeyInfo = key
        })
        validator(offCurve.root).refuses(CertificateRefusal.SIGNATURE, offCurve.chain(), "unusable key")
    }

    @Test
    fun theConfigurationIsReadableAndCopied() = runTest {
        val root = X509Certificate.parse(TestIssuer.root(backend).certificate)
        val anchors = mutableListOf(root)
        val purposes = mutableSetOf(KeyPurpose.CLIENT_AUTH)
        val validator = X509PathValidator(backend, anchors, ExpectedIdentity.commonName("x"), purposes)
        anchors.clear()
        purposes.clear()
        assertEquals(listOf(root), validator.trustAnchors)
        assertEquals(setOf(KeyPurpose.CLIENT_AUTH), validator.purposes)
        assertEquals(
            "X509PathValidator(1 trust anchors, identity=the common name x, maxChainLength=4)", validator.toString(),
        )
        val answer = validator.validate(emptyList()) as? CertificateValidation.Refused ?: fail("refused")
        assertEquals("Refused(CHAIN: An empty chain)", answer.toString())
        assertEquals("Trusted($root)", CertificateValidation.Trusted(root).toString())
    }

    private companion object {
        val NOW = Instant.parse("2026-12-25T02:00:00Z")
    }
}
