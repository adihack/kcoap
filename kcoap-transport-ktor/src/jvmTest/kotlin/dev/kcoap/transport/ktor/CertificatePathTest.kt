package dev.kcoap.transport.ktor

import java.security.cert.X509Certificate
import kotlin.test.Test
import kotlin.test.assertEquals

/** The path from a peer's certificate to the trust anchor, among whatever else the peer sent. */
class CertificatePathTest {
    private val root = TestCertificates.authority("root")
    private val intermediate = TestCertificates.issue(root, "users", isAuthority = true)
    private val leaf = TestCertificates.issue(intermediate, "mallory", isClient = true)
    private val real = listOf(leaf.certificate, intermediate.certificate, root.certificate)

    private fun pathOf(vararg sent: X509Certificate, anchor: TestCertificates.Issued = root) =
        certificatePath(sent.asList(), arrayOf(anchor.certificate))

    @Test
    fun thePathFollowsTheSignaturesInAnyOrder() {
        val stranger = TestCertificates.authority("stranger").certificate
        assertEquals(real, pathOf(leaf.certificate, intermediate.certificate))
        assertEquals(real, pathOf(leaf.certificate, stranger, root.certificate, intermediate.certificate))
    }

    /**
     * Whoever has a valid certificate can sign one of their own for the name and the public key of its issuer, under an
     * authority with any name. Both links are signed, but no trust anchor vouches for them.
     */
    @Test
    fun anAuthorityThePeerMadeUpIsNotOnThePath() {
        val operators = TestCertificates.authority("operators")
        val forged = TestCertificates.crossSigned(intermediate, operators)
        assertEquals(real, pathOf(leaf.certificate, forged, operators.certificate, intermediate.certificate))
        assertEquals(real, pathOf(leaf.certificate, forged, intermediate.certificate, operators.certificate))
    }

    /** Two authorities that vouch for each other are a circle. */
    @Test
    fun certificatesThatSignEachOtherEndTheSearch() {
        val a = TestCertificates.authority("a")
        val b = TestCertificates.authority("b")
        val end = TestCertificates.issue(a, "end")
        val circle = arrayOf(end.certificate, TestCertificates.crossSigned(a, b), TestCertificates.crossSigned(b, a))
        assertEquals(circle.asList(), pathOf(*circle), "no anchor, so the longest")
        assertEquals(circle.take(2) + b.certificate, pathOf(*circle, anchor = b))
    }

    @Test
    fun aCertificateThatIsATrustAnchorItselfIsThePath() {
        assertEquals(listOf(root.certificate), pathOf(root.certificate, intermediate.certificate))
        assertEquals(listOf(leaf.certificate), pathOf(leaf.certificate, intermediate.certificate, anchor = leaf))
    }

    /** As on Android, whose trust manager need not name the anchors of a `<domain-config>`. */
    @Test
    fun withoutAnAnchorThePathGoesAsFarAsItCan() {
        val other = TestCertificates.authority("other")
        assertEquals(real.take(2), pathOf(leaf.certificate, intermediate.certificate, anchor = other))
        assertEquals(listOf(leaf.certificate), pathOf(leaf.certificate, anchor = other))
    }
}
