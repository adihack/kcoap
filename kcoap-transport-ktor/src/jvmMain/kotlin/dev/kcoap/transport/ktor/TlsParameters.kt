package dev.kcoap.transport.ktor

import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509TrustManager

/** The versions of TLS that RFC 9325 §3.1.1 leaves. A platform may have the older one only (Android before API level 29). */
private val VERSIONS = listOf("TLSv1.3", "TLSv1.2")

/**
 * The cipher suites offered and accepted: all of TLS 1.3 (RFC 8446 §B.4), and for TLS 1.2 those that RFC 9325 §4.2
 * recommends, ECDHE with AES-GCM. The platform's defaults have more, with CBC or without forward secrecy. RFC 7925's
 * CCM_8 suites are not in JSSE.
 */
internal val TLS_CIPHER_SUITES = listOf(
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
)

internal fun tlsContext(identity: TlsIdentity?, trust: X509TrustManager?): SSLContext = SSLContext.getInstance("TLS").apply {
    // Empty rather than null, for which a platform would look for keys and trust anchors by itself.
    init(listOfNotNull(identity?.keyManager).toTypedArray(), listOfNotNull(trust).toTypedArray(), null)
}

/** The client's side of a connection to [host], with its name as SNI (RFC 6066 §3). */
internal fun SSLContext.clientEngine(host: String, alpn: Alpn): SSLEngine = createSSLEngine().apply {
    useClientMode = true
    configure(alpn)
    // Set in any case, so that the platform does not choose a name.
    sslParameters = sslParameters.apply { serverNames = listOfNotNull(serverNameOf(host)) }
}

/** The server's side of a connection. */
internal fun SSLContext.serverEngine(clientCertificates: TlsClientCertificates, alpn: Alpn): SSLEngine = createSSLEngine().apply {
    useClientMode = false
    configure(alpn)
    when (clientCertificates) {
        TlsClientCertificates.NotRequested -> Unit
        is TlsClientCertificates.Optional -> wantClientAuth = true
        is TlsClientCertificates.Required -> needClientAuth = true
    }
}

private fun SSLEngine.configure(alpn: Alpn) {
    val engine = this
    sslParameters = sslParameters.apply {
        protocols = VERSIONS.filter { it in engine.supportedProtocols }.toTypedArray()
        cipherSuites = TLS_CIPHER_SUITES.filter { it in engine.supportedCipherSuites }.toTypedArray()
        alpn.configure(this)
    }
}

/**
 * [host] as SNI has it: never an address, with or without zone, and without the trailing dot of a name. Null too for a
 * name JSSE does not take, one with an underscore for example; the server then shows its default certificate.
 */
private fun serverNameOf(host: String): SNIHostName? = try {
    if (IpAddress.parse(host) != null) null else SNIHostName(host.removeSuffix("."))
} catch (e: IllegalArgumentException) {
    null
}
