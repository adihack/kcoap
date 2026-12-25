package dev.kcoap.transport.ktor

import java.security.cert.X509Certificate

/**
 * The path that vouches for a peer, from the certificates it [sent], which passed a trust manager with these [anchors]:
 * from the end-entity certificate, each issuer that signed the one before, to the trust anchor.
 *
 * A peer sends its chain in order (RFC 5246 §7.4.2, RFC 8446 §4.4.2), but it may add what it likes, and the trust manager
 * passes over that. So the path is followed by signature rather than by position. Nor is a signature enough: anybody can
 * issue a certificate with the name and the key of a real authority under an issuer they made up, and only the search
 * for an anchor tells that one from the authority's own. Where no path leads to an anchor, because the platform keeps
 * its anchors to itself, the longest is returned.
 */
internal fun certificatePath(sent: List<X509Certificate>, anchors: Array<X509Certificate>): List<X509Certificate> {
    // The shortest paths first. Each certificate is on one of them only, so the search ends however they sign each other.
    val paths = ArrayDeque(listOf(sent.take(1)))
    val unused = sent.drop(1).toMutableList()
    var path = paths.first()
    while (paths.isNotEmpty()) {
        path = paths.removeFirst()
        val last = path.last()
        if (last in anchors) return path
        anchors.firstOrNull { isIssuer(it, last) }?.let { return path + it }
        val issuers = unused.filter { isIssuer(it, last) }
        unused -= issuers.toSet()
        issuers.mapTo(paths) { path + it }
    }
    return path
}

/** Whether [issuer] issued and signed [certificate]. */
private fun isIssuer(issuer: X509Certificate, certificate: X509Certificate): Boolean =
    issuer.subjectX500Principal == certificate.issuerX500Principal &&
        try {
            certificate.verify(issuer.publicKey)
            true
        } catch (e: Exception) {
            false
        }
