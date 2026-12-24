package dev.kcoap.coap.interop

import dev.kcoap.transport.ktor.TlsIdentity
import java.security.KeyFactory
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64

/** The certificate in [pem], as openssl writes it. */
internal fun certificateOf(pem: String): X509Certificate =
    CertificateFactory.getInstance("X.509").generateCertificate(pem.byteInputStream()) as X509Certificate

/** The [certificate] and its EC [key], both in PEM, as `openssl x509` and `openssl genpkey` write them. */
internal fun tlsIdentityOf(key: String, certificate: String): TlsIdentity {
    val pkcs8 = Base64.getMimeDecoder().decode(key.lines().filterNot { it.startsWith("-----") }.joinToString(""))
    val privateKey = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
    val password = "interop".toCharArray()
    val store = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        setKeyEntry("identity", privateKey, password, arrayOf(certificateOf(certificate)))
    }
    return TlsIdentity(store, password)
}
