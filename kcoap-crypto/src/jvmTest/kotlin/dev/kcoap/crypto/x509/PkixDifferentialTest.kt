package dev.kcoap.crypto.x509

import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.CertificateValidation
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.crypto.bc.BouncyCastleCryptoBackend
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
import dev.kcoap.testkit.ByteMutator
import kotlinx.coroutines.test.runTest
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.CertificateParsingException
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.util.Date
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Instant
import kotlin.time.toKotlinInstant
import java.security.cert.X509Certificate as JdkCertificate

/**
 * [X509PathValidator] and its parser against the JDK's PKIX implementation, over chains that are signed correctly and
 * say something odd. kcoap never trusts a chain that the JDK refuses, and where it is stricter, it is so on purpose:
 * [Oddity.isStricter].
 */
class PkixDifferentialTest {
    private val backend = DefaultCryptoBackend()
    private val factory = CertificateFactory.getInstance("X.509")
    private val now = Instant.parse("2026-12-25T02:00:00Z")
    private val clock = object : Clock {
        override fun now(): Instant = now
    }

    /** Something that can be wrong or unusual with one certificate. */
    private class Oddity(val name: String, val isStricter: Boolean = false, val change: CertificateFields.() -> Unit)

    private val oddities = listOf(
        Oddity("nothing") { },
        Oddity("an unknown extension") { extensions += extension("2a03", "0500".hexToBytes()) },
        Oddity("a name") { extensions += alternativeNames(dnsName("device.example")) },
        Oddity("a long serial number") { serialNumber = tlv(2, ByteArray(20) { 0x11 }) },
        Oddity("valid until 2050") { notAfter = generalizedTime("20500101000000Z") },
        Oddity("valid from 1950") { notBefore = utcTime("500101000000Z") },
        Oddity("expired") { notAfter = utcTime("261225015959Z") },
        Oddity("valid until now") { notAfter = utcTime("261225020000Z") },
        Oddity("valid from now") { notBefore = utcTime("261225020000Z") },
        Oddity("not valid yet") { notBefore = utcTime("261225020001Z") },
        Oddity("an unknown critical extension") { extensions += extension("2a03", "0500".hexToBytes(), true) },
        Oddity("no extensions") { extensions.clear() },
        Oddity("version 1", isStricter = true) {
            version = ByteArray(0)
            extensions.clear()
        },
        Oddity("an authority that allows none below") {
            extensions.removeAll { it.containsOid("551d13") }
            extensions += basicConstraints(true, 0)
        },
        Oddity("no authority") {
            extensions.removeAll { it.containsOid("551d13") }
            extensions += basicConstraints(false)
        },
        Oddity("a key for signatures") {
            extensions.removeAll { it.containsOid("551d0f") }
            extensions += keyUsage(0)
        },
        Oddity("a key for encryption", isStricter = true) {
            extensions.removeAll { it.containsOid("551d0f") }
            extensions += keyUsage(2)
        },
        Oddity("purposes", isStricter = true) { extensions += extendedKeyUsage(TestIssuer.CLIENT_AUTH) },
        Oddity("an extension twice") { extensions += extensions.firstOrNull() ?: ByteArray(0) },
        Oddity("another issuer") { issuer = TestCertificates.name("Nobody") },
        Oddity("another algorithm outside") { outerAlgorithm = algorithm("2a8648ce3d040303") },
        Oddity("altered after signing") { afterSigning = { it.copyOf().also { data -> data[data.size - 1] = 0x55 } } },
        Oddity("an altered signature") { signature = { it.copyOf().also { value -> value[value.size - 1] = 0x55 } } },
        Oddity("unique identifiers", isStricter = true) { uniqueIdentifiers = "81020001".hexToBytes() },
        Oddity("serial number 0", isStricter = true) { serialNumber = "020100".hexToBytes() },
        Oddity("a negative serial number", isStricter = true) { serialNumber = "0201f0".hexToBytes() },
        Oddity("a time in the wrong encoding", isStricter = true) { notAfter = generalizedTime("20300101000000Z") },
        Oddity("names constrained to these", isStricter = true) {
            // permittedSubtrees with the empty directoryName, which allows every subject.
            extensions += extension("551d1e", sequence(tlv(0xA0, sequence(tlv(0xA4, sequence())))), true)
        },
        Oddity("inhibitAnyPolicy", isStricter = true) {
            extensions += extension("551d36", "020100".hexToBytes(), true)
        },
    )

    private fun ByteArray.containsOid(hex: String): Boolean {
        val oid = TestCertificates.oid(hex)
        return (0..size - oid.size).any { copyOfRange(it, it + oid.size).contentEquals(oid) }
    }

    /** What the JDK says of [chain], which may end with the anchor. */
    private fun isTrustedByJdk(chain: List<ByteArray>, anchor: ByteArray): Boolean = try {
        val certificates = chain.map(::jdkCertificate)
        // The JDK reads what follows a certificate as the next one, and passes over it here.
        certificates.zip(chain).all { (certificate, der) -> certificate.encoded.contentEquals(der) } && run {
            val parameters = PKIXParameters(setOf(TrustAnchor(jdkCertificate(anchor), null)))
            parameters.isRevocationEnabled = false
            parameters.date = Date(now.toEpochMilliseconds())
            CertPathValidator.getInstance("PKIX").validate(factory.generateCertPath(certificates), parameters)
            true
        }
    } catch (_: GeneralSecurityException) {
        false
    }

    private fun jdkCertificate(der: ByteArray): JdkCertificate =
        factory.generateCertificate(der.inputStream()) as JdkCertificate

    private suspend fun validate(chain: List<ByteArray>, anchor: ByteArray, crypto: CryptoBackend = backend) =
        X509PathValidator(crypto, listOf(X509Certificate.parse(anchor)), ExpectedIdentity.NotChecked, clock = clock)
            .validate(chain)

    /** A root with up to two authorities below it, and the changes to each certificate from the device up. */
    private suspend fun chain(
        root: TestIssuer,
        device: KeyPair,
        changes: List<CertificateFields.() -> Unit>,
    ): List<ByteArray> {
        var issuer = root
        val authorities = changes.drop(1).reversed().mapIndexed { index, change ->
            issuer = issuer.authority("Authority $index", change = change)
            issuer.certificate
        }
        return listOf(issuer.issue("device", device, changes.first())) + authorities.reversed()
    }

    @Test
    fun oneOddityAtATime() = runTest {
        val root = TestIssuer.root(backend)
        val device = backend.generateKeyPair(KeyType.P256)
        val stricter = mutableSetOf<String>()
        val counts = mutableMapOf<Pair<Boolean, Boolean>, Int>()
        for (length in 1..3) {
            for (place in 0 until length) {
                for (oddity in oddities) {
                    val chain = chain(root, device, List(length) { if (it == place) oddity.change else { { } } })
                    for (sent in listOf(chain, chain + root.certificate)) {
                        val answer = validate(sent, root.certificate)
                        val isTrusted = answer is CertificateValidation.Trusted
                        val jdk = isTrustedByJdk(sent, root.certificate)
                        assertTrue(jdk || !isTrusted, "'${oddity.name}' at $place of $length: only kcoap trusts it")
                        val where = if (place == 0) "the device" else "an authority"
                        if (jdk && !isTrusted) stricter += "${oddity.name} at $where"
                        val seen = isTrusted to jdk
                        counts[seen] = (counts[seen] ?: 0) + 1
                    }
                }
            }
        }
        assertEquals(
            emptyList(),
            stricter.filter { name ->
                oddities.none { it.isStricter && name.startsWith(it.name + " at ") } && name !in STRICTER_AT
            },
            "kcoap is stricter than it says; all: $stricter",
        )
        assertEquals(emptySet(), STRICTER_AT - stricter, "the JDK refuses these as well; all: $stricter")
        for (oddity in oddities.filter { it.isStricter }) {
            assertTrue(stricter.any { it.startsWith(oddity.name + " at ") }, "the JDK refuses '${oddity.name}' as well")
        }
        assertTrue((counts[true to true] ?: 0) > 50 && (counts[false to false] ?: 0) > 50, "$counts")
    }

    @Test
    fun severalOdditiesAndChainsOutOfOrder() = runTest {
        val random = Random(5280)
        val root = TestIssuer.root(backend)
        val other = TestIssuer.root(backend, "Another Root")
        val device = backend.generateKeyPair(KeyType.P256)
        val counts = mutableMapOf<Pair<Boolean, Boolean>, Int>()
        repeat(CHAINS) { round ->
            val names = mutableListOf<String>()
            val changes: List<CertificateFields.() -> Unit> = List(random.nextInt(1, 4)) {
                val some = List(random.nextInt(3)) { oddities.random(random) }
                names += some.map { it.name }
                ({ some.forEach { oddity -> oddity.change(this) } })
            }
            val chain = chain(root, device, changes).toMutableList()
            when (random.nextInt(12)) {
                0 -> chain.shuffle(random)
                1 -> chain.removeAt(random.nextInt(chain.size))
                2 -> chain.add(random.nextInt(chain.size + 1), chain.random(random))
                3 -> chain.add(random.nextInt(chain.size + 1), root.certificate)
                4 -> chain += other.certificate
            }
            if (chain.isEmpty()) return@repeat
            val answer = validate(chain, root.certificate)
            val jdk = isTrustedByJdk(chain, root.certificate)
            assertTrue(jdk || answer !is CertificateValidation.Trusted, "round $round: only kcoap trusts $names")
            val seen = (answer is CertificateValidation.Trusted) to jdk
            counts[seen] = (counts[seen] ?: 0) + 1
        }
        assertTrue((counts[true to true] ?: 0) > CHAINS / 20 && (counts[false to false] ?: 0) > CHAINS / 20, "$counts")
    }

    /**
     * Random damage before signing, which every signature then covers: what kcoap reads in a certificate is what the JDK
     * reads in it, and what it trusts the JDK does too. Two readers that see different things in the same bytes are how
     * one check is passed with a certificate that another was meant to stop.
     */
    @Test
    fun randomFieldsAreReadAsTheJdkReadsThem() = runTest {
        val random = Random(2459)
        val root = TestIssuer.root(backend)
        val device = backend.generateKeyPair(KeyType.P256)
        val fields = root.fieldsFor(
            "device", device,
            mutableListOf(
                keyUsage(0, 4), basicConstraints(false),
                extendedKeyUsage(TestIssuer.CLIENT_AUTH, TestIssuer.ANY_PURPOSE),
                alternativeNames(dnsName("device.example")), extension("2a03", "0500".hexToBytes()),
            ),
        )
        val signedData = fields.signedData()
        var read = 0
        var trusted = 0
        val disagreements = mutableListOf<String>()
        repeat(DAMAGED) { round ->
            val damaged = if (round % 4 == 0) {
                ByteMutator.mutate(signedData, random)
            } else {
                signedData.copyOf().also { it[random.nextInt(it.size)] = random.nextInt(256).toByte() }
            }
            val der = root.signed(fields, damaged)
            val certificate = try {
                X509Certificate.parse(der)
            } catch (_: CertificateFormatException) {
                assertIs<CertificateValidation.Refused>(validate(listOf(der), root.certificate))
                return@repeat
            }
            read++
            val isTrusted = validate(listOf(der), root.certificate) is CertificateValidation.Trusted
            val jdk = try {
                jdkCertificate(der)
            } catch (e: GeneralSecurityException) {
                if (isTrusted) disagreements += "$round: the JDK cannot read what kcoap trusts: ${e.message}"
                return@repeat
            }
            disagreements += differences(certificate, jdk).map { "$round: $it" }
            if (isTrusted) {
                trusted++
                if (!isTrustedByJdk(listOf(der), root.certificate)) disagreements += "$round: only kcoap trusts it"
            }
        }
        assertEquals(emptyList(), disagreements)
        assertTrue(read > DAMAGED / 20 && trusted > DAMAGED / 40, "$read of $DAMAGED were read and $trusted trusted")
    }

    /** What the two read differently, if anything. */
    private fun differences(certificate: X509Certificate, jdk: JdkCertificate): List<String> {
        val fields = mutableListOf(
            Triple("version", certificate.version, jdk.version),
            Triple("serial number", BigInteger(certificate.serialNumber), jdk.serialNumber),
            Triple("notBefore", certificate.notBefore, jdk.notBefore.toInstant().toKotlinInstant()),
            Triple("notAfter", certificate.notAfter, jdk.notAfter.toInstant().toKotlinInstant()),
            Triple("authority", certificate.isCertificateAuthority, jdk.basicConstraints >= 0),
            Triple(
                "keyUsage", certificate.keyUsage,
                jdk.keyUsage?.let { bits -> KeyUsage.entries.filter { bits[it.ordinal] }.toSet() },
            ),
            Triple("purposes", certificate.extendedKeyUsage?.map { "$it" }?.toSet(), jdk.extendedKeyUsage?.toSet()),
            Triple("signed data", certificate.signature.signedData.toHex(), jdk.tbsCertificate.toHex()),
        )
        val names = certificate.subjectAlternativeNames
        try {
            val dnsNames = jdk.subjectAlternativeNames?.filter { it[0] == 2 }?.map { it[1] }.orEmpty()
            val own = names.filterIsInstance<SubjectAlternativeName.DnsName>().map { it.name }
            fields += Triple("DNS names", own, dnsNames)
        } catch (e: CertificateParsingException) {
            // The JDK knows the schema of the kinds that kcoap passes on unread, and looks at the host in a URI.
            val isReadFurther = names.any { it is SubjectAlternativeName.Other || it is SubjectAlternativeName.Uri }
            fields += Triple("alternative names $names", isReadFurther, true)
        }
        return fields.filter { (_, kcoap, other) -> kcoap != other }
            .map { (name, kcoap, other) -> "$name: $kcoap, not $other" }
    }

    /** ML-DSA (RFC 9881), which the JDK has only since version 24, with Bouncy Castle and what OpenSSL signed. */
    @Test
    fun mlDsaChainsAreValidatedWithBouncyCastle() = runTest {
        val bouncyCastle = BouncyCastleCryptoBackend(backend)
        val fixture = OpensslFixtures.CASES.single { it.name == "ML-DSA-44" }
        val chain = fixture.chain.map { it.hexToBytes() }
        val validator = X509PathValidator(
            bouncyCastle, listOf(X509Certificate.parse(fixture.anchor.hexToBytes())),
            ExpectedIdentity.dnsName(fixture.host),
            setOf(KeyPurpose.SERVER_AUTH), clock,
        )
        assertIs<CertificateValidation.Trusted>(validator.validate(chain))
        val damaged = chain.first().copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        assertIs<CertificateValidation.Refused>(validator.validate(listOf(damaged)))

        for (type in listOf(KeyType.ML_DSA_44, KeyType.ML_DSA_65, KeyType.ML_DSA_87)) {
            val root = TestIssuer.root(bouncyCastle, type = type)
            val authority = root.authority("Authority")
            val device = authority.issue("device", bouncyCastle.generateKeyPair(type))
            val answer = validate(listOf(device, authority.certificate), root.certificate, bouncyCastle)
            assertIs<CertificateValidation.Trusted>(answer, "$type: $answer")
        }
    }

    private companion object {
        const val CHAINS = 1_500
        const val DAMAGED = 4_000

        /** What is as strict only in one place: the JDK does not mind an authority as the end entity. */
        val STRICTER_AT = setOf("an authority that allows none below at the device")
    }
}
