package dev.kcoap.crypto.x509

import dev.kcoap.common.hexToBytes
import dev.kcoap.common.toHex
import dev.kcoap.crypto.EcPoints
import dev.kcoap.crypto.x509.TestCertificates.algorithm
import dev.kcoap.crypto.x509.TestCertificates.generalizedTime
import dev.kcoap.crypto.x509.TestCertificates.oid
import dev.kcoap.crypto.x509.TestCertificates.sequence
import dev.kcoap.crypto.x509.TestCertificates.tlv
import dev.kcoap.crypto.x509.TestCertificates.utcTime
import dev.kcoap.crypto.x509.TestIssuer.Companion.alternativeNames
import dev.kcoap.crypto.x509.TestIssuer.Companion.dnsName
import dev.kcoap.crypto.x509.TestIssuer.Companion.extendedKeyUsage
import dev.kcoap.crypto.x509.TestIssuer.Companion.extension
import dev.kcoap.crypto.x509.TestIssuer.Companion.keyUsage
import dev.kcoap.crypto.x509.TestIssuer.Companion.uri
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Instant

/** The fields and extensions of a certificate (RFC 5280 §4.1, §4.2), each in the one encoding DER has for it. */
class CertificateFieldsTest {
    /** A certificate that parses, after [change]. Nothing here looks at the signature. */
    private fun parse(change: CertificateFields.() -> Unit = {}): X509Certificate {
        val fields = CertificateFields(
            signatureAlgorithm = algorithm("2a8648ce3d040302"),
            issuer = TestCertificates.name("issuer"),
            subject = TestCertificates.name("subject"),
            subjectPublicKeyInfo = TestCertificates.subjectPublicKeyInfo(
                algorithm(TestCertificates.EC_PUBLIC_KEY, TestCertificates.P_256),
                EcPoints.P256_G_UNCOMPRESSED.hexToBytes(),
            ),
            extensions = mutableListOf(),
        ).apply(change)
        val signature = TestCertificates.bitString(fields.signature(ByteArray(8)))
        return X509Certificate.parse(
            sequence(fields.signedData(), fields.outerAlgorithm ?: fields.signatureAlgorithm, signature),
        )
    }

    private fun refused(case: String, change: CertificateFields.() -> Unit) {
        assertFailsWith<CertificateFormatException>(case) { parse(change) }
    }

    private fun withExtension(oidHex: String, valueHex: String): X509Certificate =
        parse { extensions += extension(oidHex, valueHex.hexToBytes()) }

    @Test
    fun aSerialNumberIsFoundHoweverAToolWritesIt() {
        val certificate = parse { serialNumber = "0203008d0a".hexToBytes() }
        for (same in listOf("8D0A", "8d0a", "8d:0a", "00:8D:0a", "008d0a", "08d0a")) {
            assertTrue(certificate.hasSerialNumber(same), same)
        }
        for (other in listOf("8d0b", "8d", "0a", "8d0a00", "18d0a", "0", "8:d:0")) {
            assertFalse(certificate.hasSerialNumber(other), other)
        }
        // Whoever compares with one of these has a list that would let everybody pass.
        for (none in listOf("", ":", "0x8d0a", "8d 0a", "-8d0a", "8d0a\n", "\u0668")) {
            assertFailsWith<IllegalArgumentException>(none) { certificate.hasSerialNumber(none) }
        }
        assertTrue(parse { serialNumber = "020100".hexToBytes() }.hasSerialNumber("00"))
    }

    @Test
    fun theFieldsAreRead() {
        val certificate = parse {
            serialNumber = "02020080".hexToBytes()
            extensions += keyUsage(0, 4)
            extensions += extendedKeyUsage(TestIssuer.SERVER_AUTH, "2a03")
            extensions += TestIssuer.basicConstraints(true, 3)
            extensions += alternativeNames(
                dnsName("Device.example"), uri("urn:dev:mac:0024befffe804ff1"), tlv(0x87, byteArrayOf(10, 0, 0, 1)),
                tlv(0x81, "a@b.example".encodeToByteArray()),
            )
        }
        assertEquals("0080", certificate.serialNumber.toHex())
        assertEquals(Instant.parse("2026-01-01T00:00:00Z"), certificate.notBefore)
        assertEquals(Instant.parse("2036-01-01T00:00:00Z"), certificate.notAfter)
        assertEquals(setOf(KeyUsage.DIGITAL_SIGNATURE, KeyUsage.KEY_AGREEMENT), certificate.keyUsage)
        assertEquals(setOf(KeyPurpose.SERVER_AUTH, KeyPurpose.of("1.2.3")), certificate.extendedKeyUsage)
        assertTrue(certificate.isCertificateAuthority)
        assertEquals(3, certificate.extensions.pathLengthConstraint)
        assertEquals(
            "[DNS:Device.example, URI:urn:dev:mac:0024befffe804ff1, IP:0a000001, Other(1, 11 bytes)]",
            certificate.subjectAlternativeNames.toString(),
        )
        val other = assertIs<SubjectAlternativeName.Other>(certificate.subjectAlternativeNames.last())
        assertContentEquals("a@b.example".encodeToByteArray(), other.value)
        assertFalse(certificate.isSelfIssued)

        val bare = parse()
        assertNull(bare.keyUsage)
        assertNull(bare.extendedKeyUsage)
        assertFalse(bare.isCertificateAuthority)
        assertEquals(emptyList(), bare.subjectAlternativeNames)
    }

    /** RFC 5280 §4.1.2.5: UTCTime until 2049, GeneralizedTime from 2050 on, in UTC with seconds. */
    @Test
    fun rfc5280Section4_1_2_5TimesHaveOneEncoding() {
        for ((encoded, expected) in listOf(
            utcTime("491231235959Z") to "2049-12-31T23:59:59Z",
            utcTime("500101000000Z") to "1950-01-01T00:00:00Z",
            utcTime("991231235959Z") to "1999-12-31T23:59:59Z",
            utcTime("000101000000Z") to "2000-01-01T00:00:00Z",
            utcTime("700101000000Z") to "1970-01-01T00:00:00Z",
            utcTime("691231235959Z") to "1969-12-31T23:59:59Z",
            utcTime("240229120000Z") to "2024-02-29T12:00:00Z",
            utcTime("240301000000Z") to "2024-03-01T00:00:00Z",
            generalizedTime("20500101000000Z") to "2050-01-01T00:00:00Z",
            generalizedTime("20960229000000Z") to "2096-02-29T00:00:00Z",
            generalizedTime("21000301000000Z") to "2100-03-01T00:00:00Z",
            generalizedTime("24000229000000Z") to "2400-02-29T00:00:00Z",
            generalizedTime("99991231235959Z") to "9999-12-31T23:59:59Z",
        )) {
            assertEquals(Instant.parse(expected), parse { notAfter = encoded }.notAfter, expected)
        }
        for (wrong in listOf(
            generalizedTime("20491231235959Z"), // a UTCTime until 2049
            generalizedTime("19500101000000Z"),
            utcTime("2601010000Z"), // without seconds
            utcTime("260101000000+0100"),
            utcTime("26010100000Z0"),
            utcTime("2601010000000"),
            utcTime("20260101000000Z"),
            generalizedTime("20500101000000.5Z"),
            generalizedTime("205001010000Z"),
            generalizedTime("500101000000Z"),
            generalizedTime("205001010000000"),
            utcTime("260229000000Z"), // no leap year
            generalizedTime("21000229000000Z"), // nor this one
            utcTime("260431000000Z"),
            utcTime("260001000000Z"),
            utcTime("261301000000Z"),
            utcTime("260100000000Z"),
            utcTime("260132000000Z"),
            utcTime("260101240000Z"),
            utcTime("260101006000Z"),
            utcTime("260101000060Z"),
            utcTime("26 101000000Z"),
            utcTime("-10101000000Z"),
            tlv(0x0C, "260101000000Z".encodeToByteArray()),
            tlv(0x17, ByteArray(0)),
        )) {
            refused(wrong.toHex()) { notAfter = wrong }
            refused(wrong.toHex()) { notBefore = wrong }
        }
        refused("three times") { notAfter += utcTime("260101000000Z") }
    }

    /** RFC 5280 §4.2.1.3, with the named-bit rule of X.690 §11.2.2. */
    @Test
    fun rfc5280Section4_2_1_3KeyUsageHasOneEncoding() {
        fun keyUsage(hex: String) = withExtension("551d0f", hex).keyUsage
        assertEquals(setOf(KeyUsage.DIGITAL_SIGNATURE), keyUsage("03020780"))
        assertEquals(setOf(KeyUsage.KEY_CERT_SIGN, KeyUsage.CRL_SIGN), keyUsage("03020106"))
        assertEquals(setOf(KeyUsage.ENCIPHER_ONLY), keyUsage("03020001"))
        assertEquals(setOf(KeyUsage.KEY_AGREEMENT, KeyUsage.DECIPHER_ONLY), keyUsage("0303070880"))
        assertEquals(KeyUsage.entries.toSet(), keyUsage("030307ff80"))
        for (wrong in listOf(
            "030100", "0300", "03020000", "03020700", // no bit at all
            "03020080", "03020680", "0303078000", // zero bits at the end
            "03020781", "03020880", "0302ff80", // set bits, or more than a byte, declared unused
            "0303068040", "030400800080", // a tenth bit and more
            "04020780", "0302078000", "030207", "",
        )) {
            assertFailsWith<CertificateFormatException>(wrong) { keyUsage(wrong) }
        }
    }

    @Test
    fun rfc5280Section4_2_1_9BasicConstraintsHaveOneEncoding() {
        fun constraints(hex: String) =
            withExtension("551d13", hex).extensions.let { it.isAuthority to it.pathLengthConstraint }
        assertEquals(false to null, constraints("3000"))
        assertEquals(true to null, constraints("30030101ff"))
        assertEquals(true to 0, constraints("30060101ff020100"))
        assertEquals(true to 200, constraints("30070101ff020200c8"))
        assertEquals(true to Int.MAX_VALUE, constraints("300f0101ff020a00ffffffffffffffffff"))
        for (wrong in listOf(
            "3003010100", // FALSE is the default, which DER leaves out
            "3003010101", // TRUE is FF
            "30040102ffff",
            "300401010000",
            "3003020100", // a path length for no authority
            "30060101ff0201ff", // -1
            "30070101ff02020001", // padded
            "30050101ff0200",
            "30080101ff0201000500",
            "30030101ff00",
            "0101ff",
        )) {
            assertFailsWith<CertificateFormatException>(wrong) { constraints(wrong) }
        }
    }

    @Test
    fun rfc5280Section4_2_1_6AlternativeNamesAreNamesOrNothing() {
        fun names(vararg names: ByteArray) = parse { extensions += alternativeNames(*names) }.subjectAlternativeNames
        val address = assertIs<SubjectAlternativeName.IpAddress>(names(tlv(0x87, ByteArray(16) { 1 })).single())
        assertEquals(16, address.address.size)
        assertEquals("*.example", assertIs<SubjectAlternativeName.DnsName>(names(dnsName("*.example")).single()).name)
        val otherName = sequence(oid("2a03"), tlv(0xA0, tlv(0x0C, byteArrayOf(65)))).also { it[0] = 0xA0.toByte() }
        assertEquals(0, assertIs<SubjectAlternativeName.Other>(names(otherName).single()).number)
        val directoryName = tlv(0xA4, TestCertificates.name("x"))
        assertEquals(4, assertIs<SubjectAlternativeName.Other>(names(directoryName).single()).number)
        assertEquals(8, assertIs<SubjectAlternativeName.Other>(names(tlv(0x88, byteArrayOf(0x2A, 3))).single()).number)
        for ((case, wrong) in mapOf(
            "a NUL, which ends the name for some" to dnsName("device.example\u0000.attacker.example"),
            "a space" to dnsName(" "),
            "a line break" to uri("coap://a\nb"),
            "no name" to dnsName(""),
            "no URI" to uri(""),
            "a relative URI" to uri("device.example"),
            "a URI without a scheme" to uri("://device.example"),
            "a scheme that is none" to uri("7a:b"),
            "an otherName that is no DER" to tlv(0xA0, "device".encodeToByteArray()),
            "an otherName without content" to tlv(0xA0, ByteArray(0)),
            "a directoryName that is no name" to tlv(0xA4, sequence(sequence())),
            "two directoryNames in one" to tlv(0xA4, TestCertificates.name("x") + TestCertificates.name("y")),
            "a registeredID that is none" to tlv(0x88, byteArrayOf(-1)),
            "an rfc822Name with a line break" to tlv(0x81, "a\nb".encodeToByteArray()),
            "not ASCII" to dnsName("gerät.example"),
            "an address of 5 bytes" to tlv(0x87, ByteArray(5)),
            "a constructed string" to tlv(0xA2, dnsName("a")),
            "a primitive directoryName" to tlv(0x84, ByteArray(0)),
            "a kind that is none" to tlv(0x89, byteArrayOf(1)),
            "a universal string" to tlv(0x16, byteArrayOf(65)),
        )) {
            assertFailsWith<CertificateFormatException>(case) { names(wrong) }
        }
        assertFailsWith<CertificateFormatException>("no names") { names() }
    }

    @Test
    fun extensionsHaveOneEncoding() {
        refused("no extensions in the field") { extensions += ByteArray(0) }
        refused("FALSE written out") {
            extensions += sequence(oid("2a03"), "010100".hexToBytes(), tlv(4, ByteArray(0)))
        }
        refused("a value that is no OCTET STRING") { extensions += sequence(oid("2a03"), tlv(3, byteArrayOf(0))) }
        refused("a fourth field") { extensions += sequence(oid("2a03"), tlv(4, ByteArray(0)), tlv(5, ByteArray(0))) }
        refused("something behind the value") { extensions += extension("551d13", "30000500".hexToBytes()) }
        refused("no purposes") { extensions += extendedKeyUsage() }
        refused("a second list of extensions") {
            extensions += extension("2a03", ByteArray(0))
            afterExtensions = tlv(0xA3, sequence(extension("2a04", ByteArray(0))))
        }
        refused("unique identifiers behind them") {
            extensions += extension("2a03", ByteArray(0))
            afterExtensions = "81020001".hexToBytes()
        }
        // What kcoap does not read may hold anything.
        parse { extensions += extension("2a03", "ffff".hexToBytes()) }
    }

    @Test
    fun x690Section10_1LengthsHaveOneEncoding() {
        fun content(header: String, size: Int): ByteArray =
            DerReader(header.hexToBytes() + ByteArray(size)).read(DerReader.OCTET_STRING).content()
        for ((header, size) in listOf("0400" to 0, "047f" to 127, "048180" to 128, "04820100" to 256)) {
            assertEquals(size, content(header, size).size, header)
        }
        val wrong = listOf("0480" to 0, "048100" to 0, "04817f" to 127, "04820080" to 128, "0483000100" to 256)
        for ((header, size) in wrong + listOf("048400000100" to 256, "04ff" to 127, "0481" to 0, "0401" to 0)) {
            assertFailsWith<CertificateFormatException>(header) { content(header, size) }
        }
    }

    @Test
    fun uniqueIdentifiersCameWithVersion2() {
        val identifiers = "81020001".hexToBytes()
        refused("in v1") {
            version = ByteArray(0)
            uniqueIdentifiers = identifiers
        }
        val certificate = parse {
            version = "a003020101".hexToBytes()
            uniqueIdentifiers = identifiers
        }
        assertEquals(2, certificate.version)
        assertTrue(certificate.hasUniqueIdentifiers)
    }

    @Test
    fun objectIdentifiersHaveOneEncoding() {
        for (wrong in listOf("", "2a80", "2a8003", "802a", "2a83")) {
            refused(wrong) { extensions += extension(wrong, ByteArray(0)) }
        }
        // An arc of 128 bits, as in the identifiers made of a UUID (2.25), is one like any other.
        val uuid = "6983f8e9a08ce1dfa3bd97e9d0f8a0c1b2937f"
        assertEquals("OID $uuid", parse { extensions += extendedKeyUsage(uuid) }.extendedKeyUsage!!.single().toString())
    }

    @Test
    fun anAttributeOfANameIsFoundByItsIdentifier() {
        fun attribute(type: String, tag: Int, value: ByteArray) = tlv(0x31, sequence(oid(type), tlv(tag, value)))
        val deviceId = "2b0601040182a27c0101" // 1.3.6.1.4.1.37244.1.1
        val uuid = "6983f09da7ebcfdee0c7a1a7b2c0948cc8f9d776"
        val named = parse {
            subject = sequence(
                attribute("550403", 0x0C, "x".encodeToByteArray()),
                attribute(deviceId, 0x0C, "Gerät 7".encodeToByteArray()),
                attribute(uuid, 0x13, "printable".encodeToByteArray()),
                attribute("550405", 0x16, "ia5".encodeToByteArray()),
                attribute("55040a", 0x0C, "one".encodeToByteArray()),
                attribute("55040a", 0x0C, "two".encodeToByteArray()),
                attribute("55040b", 0x04, "bytes".encodeToByteArray()),
                attribute("55040c", 0x0C, byteArrayOf(-1)),
                attribute("550407", 0x13, byteArrayOf(-28)),
            )
            issuer = sequence(attribute(deviceId, 0x0C, "authority".encodeToByteArray()))
        }

        assertEquals("x", named.subjectAttribute("2.5.4.3"))
        assertEquals("Gerät 7", named.subjectAttribute("1.3.6.1.4.1.37244.1.1"))
        assertEquals("printable", named.subjectAttribute("2.25.329800735698586629295641978511506172918"))
        assertEquals("ia5", named.subjectAttribute("2.5.4.5"))
        assertEquals("authority", named.issuerAttribute("1.3.6.1.4.1.37244.1.1"))
        assertNull(named.issuerAttribute("2.5.4.3"))
        assertNull(named.subjectAttribute("1.3.6.1.4.1.37244.1"), "only the start of one")
        assertNull(named.subjectAttribute("2.5.4.10"), "nothing says which of two the issuer checked")
        assertNull(named.subjectAttribute("2.5.4.11"), "an OCTET STRING is no text")
        assertNull(named.subjectAttribute("2.5.4.12"), "not UTF-8")
        assertNull(named.subjectAttribute("2.5.4.7"), "not ASCII")
        val wrongOnes = listOf(
            "", "2", "3.1", "1.40", "0.100", "2.5.", ".2.5", "2..5", "2.05", "2.5.4.x", "2.-5", "2.٣", "99999999999.1",
        )
        for (wrong in wrongOnes) {
            assertFailsWith<IllegalArgumentException>(wrong) { named.subjectAttribute(wrong) }
        }
    }

    @Test
    fun anObjectIdentifierHasTheEncodingOfX690() {
        // From an encoder written for this test alone.
        val known = mapOf(
            "0.0" to "00", "1.39" to "4f", "2.39" to "77", "2.47" to "7f", "2.48" to "8100", "2.999" to "8837",
            "2.100.3" to "813403", "1.2.840.113549.1.9.1" to "2a864886f70d010901",
            "2.999.18446744073709551616" to "883782808080808080808000",
        )
        for ((dotted, encoded) in known) assertEquals(encoded, objectIdentifierOf(dotted), dotted)
    }

    /** What an application decides on after the validation is what was validated. */
    @Test
    fun theNamesDoNotChangeWithTheCallersArray() {
        val der = TestCertificates.certificate(
            TestCertificates.algorithm(TestCertificates.X25519), ByteArray(32) { 9 }, "device",
        )
        val certificate = X509Certificate.parse(der)
        der.fill('!'.code.toByte())
        assertEquals("device", certificate.subjectAttribute("2.5.4.3"))
        assertEquals("Test CA", certificate.issuerAttribute("2.5.4.3"))
    }

    @Test
    fun namesHaveOneEncoding() {
        fun attribute(type: String, tag: Int, value: ByteArray) = sequence(oid(type), tlv(tag, value))
        val organization = attribute("55040a", 0x13, "Org".encodeToByteArray())
        val commonName = attribute("550403", 0x0C, "x".encodeToByteArray())
        fun subjectOf(vararg rdns: ByteArray) = parse { subject = sequence(*rdns) }

        assertEquals("x", subjectOf(tlv(0x31, organization), tlv(0x31, commonName)).subjectCommonName)
        assertEquals("x", subjectOf(tlv(0x31, commonName + organization)).subjectCommonName)
        assertNull(subjectOf().subjectCommonName)
        // Of two names an issuer may have checked only one, and the other can be in a type that is not read.
        assertNull(subjectOf(tlv(0x31, commonName), tlv(0x31, commonName)).subjectCommonName)
        val inBmp = attribute("550403", 0x1E, byteArrayOf(0, 65))
        assertNull(subjectOf(tlv(0x31, commonName), tlv(0x31, inBmp)).subjectCommonName)

        refused("an unsorted SET") { subject = sequence(tlv(0x31, organization + commonName)) }
        refused("the same attribute twice in a SET") { subject = sequence(tlv(0x31, commonName + commonName)) }
        refused("an empty SET") { subject = sequence(tlv(0x31, ByteArray(0))) }
        refused("an attribute without a value") { issuer = sequence(tlv(0x31, sequence(oid("550403")))) }
        refused("an attribute with two") {
            issuer = sequence(tlv(0x31, sequence(oid("550403"), tlv(0x0C, ByteArray(1)), tlv(0x0C, ByteArray(1)))))
        }
        for (tag in listOf(0x13, 0x16)) {
            refused("a character that type $tag does not have") {
                subject = sequence(tlv(0x31, attribute("550403", tag, "gerät".encodeToByteArray())))
            }
        }
        val inUtf8 = attribute("550403", 0x0C, "gerät".encodeToByteArray())
        assertEquals("gerät", subjectOf(tlv(0x31, inUtf8)).subjectCommonName)
        refused("no UTF-8") { subject = sequence(tlv(0x31, attribute("550403", 0x0C, byteArrayOf(-1)))) }
        // Names are the same when their encodings are, whatever they would look like.
        val printable = parse { subject = sequence(tlv(0x31, attribute("550403", 0x13, "issuer".encodeToByteArray()))) }
        assertFalse(printable.isSelfIssued)
        assertNotEquals(printable.subject, printable.issuer)
        assertNotEquals<Any>(printable.subject, "issuer")
        val same = parse { subject = issuer }
        assertTrue(same.isSelfIssued)
        assertEquals(same.subject.hashCode(), same.issuer.hashCode())
    }

    /** RFC 5480 §2.1.1, RFC 8410 §3: a curve and nothing else for EC keys, nothing at all for the others. */
    @Test
    fun keysHaveNoOtherParameters() {
        val point = TestCertificates.bitString(EcPoints.P256_G_UNCOMPRESSED.hexToBytes())
        refused("a parameter after the curve") {
            subjectPublicKeyInfo = sequence(
                sequence(oid(TestCertificates.EC_PUBLIC_KEY), oid(TestCertificates.P_256), "0500".hexToBytes()), point,
            )
        }
        refused("NULL for Ed25519") {
            subjectPublicKeyInfo =
                sequence(sequence(oid("2b6570"), "0500".hexToBytes()), TestCertificates.bitString(ByteArray(32)))
        }
    }

    @Test
    fun keyPurposesAreObjectIdentifiers() {
        for (oid in listOf(
            "1.3.6.1.5.5.7.3.1", "2.5.29.37.0", "0.0", "0.39", "1.0.1", "2.999.3", "2.40.18446744073709551615",
        )) {
            assertEquals(oid, KeyPurpose.of(oid).toString())
        }
        assertEquals(KeyPurpose.CLIENT_AUTH, KeyPurpose.of("1.3.6.1.5.5.7.3.2"))
        assertEquals(KeyPurpose.CLIENT_AUTH.hashCode(), KeyPurpose.of("1.3.6.1.5.5.7.3.2").hashCode())
        assertNotEquals(KeyPurpose.CLIENT_AUTH, KeyPurpose.SERVER_AUTH)
        assertNotEquals<Any>(KeyPurpose.CLIENT_AUTH, "1.3.6.1.5.5.7.3.2")
        for (wrong in listOf(
            "", "1", "1.", ".1", "1..2", "3.1", "0.40", "1.40", "1.02", "1.+2", "1.-2", "1.a",
            "1.2.18446744073709551616", "2.18446744073709551615",
        )) {
            assertFailsWith<IllegalArgumentException>(wrong) { KeyPurpose.of(wrong) }
        }
    }
}
