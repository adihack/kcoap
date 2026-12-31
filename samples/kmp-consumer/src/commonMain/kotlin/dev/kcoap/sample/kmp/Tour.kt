package dev.kcoap.sample.kmp

import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.cose.CoseCurve
import dev.kcoap.cose.CoseKey
import dev.kcoap.cose.CoseKeyType
import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.AuthenticationCredential
import dev.kcoap.edhoc.AuthenticationKind
import dev.kcoap.edhoc.CipherSuite
import dev.kcoap.edhoc.CredentialIdentifier
import dev.kcoap.edhoc.EdhocInitiatorConfig
import dev.kcoap.edhoc.EdhocMethod
import dev.kcoap.edhoc.EdhocResponderConfig
import dev.kcoap.edhoc.LocalCredential
import dev.kcoap.edhoc.TrustedCredentials
import dev.kcoap.edhoc.oscore.CombinedRequestServer
import dev.kcoap.edhoc.oscore.EdhocClientHandshake
import dev.kcoap.edhoc.oscore.EdhocIdentity
import dev.kcoap.edhoc.oscore.EdhocResource
import dev.kcoap.edhoc.oscore.EdhocServer
import dev.kcoap.edhoc.oscore.PeerSecurity
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.transport.DatagramTransport
import kotlinx.coroutines.CoroutineScope

/**
 * What an application gets from kcoap on every target: a CoAP server and a client (RFC 7252), and EDHOC (RFC 9528),
 * which gives both an OSCORE context (RFC 8613), with the platform's cryptography. The transports come from outside,
 * a network in memory or sockets. The code is docs/getting-started.md's, "EDHOC, then OSCORE".
 */
class Tour(private val server: LocalCredential, private val client: LocalCredential) {
    /** A server with the resource `lights`, for clients that EDHOC authenticated. */
    fun serve(transport: DatagramTransport, scope: CoroutineScope): CoapServer {
        val contexts = InMemoryContextRepository()
        val config = EdhocResponderConfig(
            methods = setOf(EdhocMethod.SIGNATURE_SIGNATURE),
            cipherSuites = listOf(CipherSuite.SUITE_0),
            credentials = listOf(server),
            credentialResolver = TrustedCredentials(crypto, listOf(client.credential)),
        )
        val edhoc = EdhocServer(config, crypto, contexts)
        val security = CombinedRequestServer(edhoc, OscoreServer(contexts))
        return CoapServer(transport, scope, CoapServerConfig(security = security)) {
            resource(".well-known") { add(EdhocResource(edhoc)) }
            resource("lights") {
                get {
                    val peer = (securityIdentity as EdhocIdentity).peerCredential
                    CoapResponse.content("on for ${peer.claimsSet?.subject}")
                }
            }
        }
    }

    /** Reads `lights` from the server at [address], with OSCORE after an EDHOC handshake. */
    suspend fun read(transport: DatagramTransport, address: String, scope: CoroutineScope): String {
        val peers = PeerSecurity()
        val coap = CoapClient(transport, scope, CoapClientConfig { security = peers })
        try {
            val config = EdhocInitiatorConfig(
                method = EdhocMethod.SIGNATURE_SIGNATURE,
                cipherSuites = listOf(CipherSuite.SUITE_0),
                credentials = listOf(client),
                credentialResolver = TrustedCredentials(crypto, listOf(server.credential)),
            )
            val uri = CoapUri.parse(address)
            val (_, protection) = EdhocClientHandshake.over(coap, uri, config, crypto).runCombined()
            peers.install(coap, uri, protection)
            return coap.get("$address/lights").payloadAsText()
        } finally {
            coap.close()
        }
    }

    companion object {
        /** The platform's cryptography: the JDK's, OpenSSL, CryptoKit or WebCrypto. */
        private val crypto = DefaultCryptoBackend()

        /** What [read] returns when everything works. */
        const val EXPECTED = "on for client"

        /** A tour with new keys for both sides. */
        suspend fun create(): Tour = Tour(credential("server", 0x05), credential("client", 0x0c))

        private suspend fun credential(subject: String, kid: Byte): LocalCredential {
            val keys = crypto.generateKeyPair(KeyType.ED25519)
            val key = CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, keys.publicKey, kid = byteArrayOf(kid))
            return LocalCredential(
                AuthenticationCredential.ccs(CwtClaimsSet(subject, key)),
                CredentialIdentifier.KeyId(byteArrayOf(kid)),
                keys.privateKey,
                AuthenticationKind.SIGNATURE,
            )
        }
    }
}
