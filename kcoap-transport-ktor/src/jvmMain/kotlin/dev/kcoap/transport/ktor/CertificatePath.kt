package dev.kcoap.transport.ktor

import java.security.cert.X509Certificate

/** More certificates than any real path has; a bound for a chain built to loop. */
private const val MAX_PATH = 10

/**
 * The path that was validated from the certificates a peer [sent], which passed a trust manager with these [anchors]:
 * from the end-entity certificate, each issuer that signed the one before, until a self-signed certificate or a trust
 * anchor that signed the last. A peer sends its chain in order (RFC 5246 §7.4.2, RFC 8446 §4.4.2) but may add
 * certificates that have nothing to do with it, so the path is followed by signature rather than by position.
 */
internal fun certificatePath(sent: List<X509Certificate>, anchors: Array<X509Certificate>): List<X509Certificate> {
    val path = mutableListOf(sent[0])
    val unused = sent.drop(1).toMutableList()
    while (path.size <= MAX_PATH) {
        val last = path.last()
        if (isIssuer(last, last)) return path
        val anchor = anchors.firstOrNull { isIssuer(it, last) }
        if (anchor != null) return path.apply { add(anchor) }
        val next = unused.firstOrNull { isIssuer(it, last) } ?: return path
        unused.remove(next)
        path += next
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
