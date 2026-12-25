package dev.kcoap.transport.ktor

import java.security.KeyStore
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.X509ExtendedKeyManager

/**
 * The certificate one side of a TLS connection shows, with its chain, and the private key for it: a server's
 * ([TlsServerConfig.identity]) or a client's ([TlsClientConfig.identity]).
 *
 * @property keyManager chooses the certificate when there are several and has the private key, which can stay in
 *   hardware. An *extended* key manager, since the TLS engine kcoap uses asks no other for a certificate; the
 *   platform's `KeyManagerFactory` makes them.
 */
public class TlsIdentity(public val keyManager: X509ExtendedKeyManager) {
    /**
     * The private keys of [keyStore] and their certificates, as they are now.
     *
     * @param password of the keys; null where the key store has none, as Android's.
     * @throws IllegalArgumentException when the key store has no private key.
     * @throws java.security.UnrecoverableKeyException when [password] is wrong.
     */
    public constructor(keyStore: KeyStore, password: CharArray?) : this(keyManagerOf(keyStore, password))

    override fun toString(): String = "TlsIdentity"

    private companion object {
        fun keyManagerOf(keyStore: KeyStore, password: CharArray?): X509ExtendedKeyManager {
            require(keyStore.aliases().asSequence().any { keyStore.isKeyEntry(it) }) { "The key store has no private key" }
            val factory = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
            factory.init(keyStore, password)
            return factory.keyManagers.filterIsInstance<X509ExtendedKeyManager>().first()
        }
    }
}
