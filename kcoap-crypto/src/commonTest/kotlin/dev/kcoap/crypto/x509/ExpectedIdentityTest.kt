package dev.kcoap.crypto.x509

import dev.kcoap.common.hexToBytes
import dev.kcoap.crypto.EcPoints
import dev.kcoap.crypto.x509.TestCertificates.algorithm
import dev.kcoap.crypto.x509.TestCertificates.sequence
import dev.kcoap.crypto.x509.TestCertificates.tlv
import dev.kcoap.crypto.x509.TestIssuer.Companion.alternativeNames
import dev.kcoap.crypto.x509.TestIssuer.Companion.dnsName
import dev.kcoap.crypto.x509.TestIssuer.Companion.uri
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Whom a certificate names (RFC 7925 §4.4.1, §4.4.2). */
class ExpectedIdentityTest {
    private fun certificate(commonName: String, vararg names: ByteArray): X509Certificate {
        val fields = CertificateFields(
            signatureAlgorithm = algorithm("2a8648ce3d040302"),
            issuer = TestCertificates.name("issuer"),
            subject = TestCertificates.name(commonName),
            subjectPublicKeyInfo = TestCertificates.subjectPublicKeyInfo(
                algorithm(TestCertificates.EC_PUBLIC_KEY, TestCertificates.P_256),
                EcPoints.P256_G_UNCOMPRESSED.hexToBytes(),
            ),
            extensions = if (names.isEmpty()) mutableListOf() else mutableListOf(alternativeNames(*names)),
        )
        return X509Certificate.parse(
            sequence(fields.signedData(), fields.signatureAlgorithm, TestCertificates.bitString(ByteArray(8))),
        )
    }

    private val device = certificate(
        "device-7", dnsName("gateway.example"), dnsName("Second.Example"), uri("urn:dev:mac:0024befffe804ff1"),
        tlv(0x87, byteArrayOf(10, 0, 0, 1)),
    )

    @Test
    fun eachKindOfNameMatchesOnlyItsOwn() = runTest {
        for (match in listOf(
            ExpectedIdentity.dnsName("gateway.example"),
            ExpectedIdentity.dnsName("GATEWAY.example"),
            ExpectedIdentity.dnsName("second.example"),
            ExpectedIdentity.uri("urn:dev:mac:0024befffe804ff1"),
            ExpectedIdentity.ipAddress(byteArrayOf(10, 0, 0, 1)),
            ExpectedIdentity.commonName("device-7"),
            ExpectedIdentity.NotChecked,
            ExpectedIdentity.anyOf(listOf("other", "device-7").map(ExpectedIdentity::commonName)),
            ExpectedIdentity { it.subjectCommonName in setOf("device-7") },
        )) {
            assertTrue(match.matches(device), match.toString())
        }
        for (mismatch in listOf(
            ExpectedIdentity.dnsName("example"),
            ExpectedIdentity.dnsName("a.gateway.example"),
            ExpectedIdentity.dnsName("device-7"), // a commonName is no DNS name
            ExpectedIdentity.uri("urn:dev:mac:0024BEFFFE804FF1"),
            ExpectedIdentity.uri("dns:gateway.example"),
            ExpectedIdentity.ipAddress(byteArrayOf(10, 0, 0, 2)),
            ExpectedIdentity.ipAddress(ByteArray(16)),
            ExpectedIdentity.commonName("Device-7"),
            ExpectedIdentity.commonName("gateway.example"),
            ExpectedIdentity.anyOf(listOf(ExpectedIdentity.commonName("other"))),
        )) {
            assertFalse(mismatch.matches(device), mismatch.toString())
        }
    }

    /** RFC 7925 §4.4.1: no wildcards. */
    @Test
    fun aWildcardIsNoName() = runTest {
        val wildcard = certificate("x", dnsName("*.example"))
        assertFalse(ExpectedIdentity.dnsName("gateway.example").matches(wildcard))
        assertFailsWith<IllegalArgumentException> { ExpectedIdentity.dnsName("*.example") }
    }

    @Test
    fun anIdentityThatNobodyCanHaveIsAMistake() {
        for (name in listOf(
            "", ".", "a.", ".a", "a..b", "-a.example", "a-.example", "a_b", "gerät.example", "a b", "a:1",
            "a".repeat(64),
            List(64) { "abc" }.joinToString("."),
        )) {
            assertFailsWith<IllegalArgumentException>(name) { ExpectedIdentity.dnsName(name) }
        }
        ExpectedIdentity.dnsName("a".repeat(63) + ".xn--gert-qoa.example")
        for (uri in listOf("", ":", "gateway.example", ":a", "urn:gerät", "urn: a")) {
            assertFailsWith<IllegalArgumentException>(uri) { ExpectedIdentity.uri(uri) }
        }
        assertFailsWith<IllegalArgumentException> { ExpectedIdentity.ipAddress(ByteArray(5)) }
        assertFailsWith<IllegalArgumentException> { ExpectedIdentity.commonName("") }
        assertFailsWith<IllegalArgumentException> { ExpectedIdentity.anyOf(emptyList()) }
    }

    @Test
    fun identitiesSayWhomTheyExpect() = runTest {
        val address = byteArrayOf(10, 0, 0, 1)
        val identity = ExpectedIdentity.ipAddress(address)
        address.fill(0)
        assertTrue(identity.matches(device), "the address is copied")
        assertEquals("the address IP:0a000001", identity.toString())
        assertEquals("the DNS name a.example", ExpectedIdentity.dnsName("a.example").toString())
        assertEquals("the URI urn:a", ExpectedIdentity.uri("urn:a").toString())
        assertEquals("any of 1 expected peers", ExpectedIdentity.anyOf(listOf(identity)).toString())
        assertEquals("any peer", ExpectedIdentity.NotChecked.toString())
    }
}
