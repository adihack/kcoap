package dev.kcoap.load

import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.cose.CoseCurve
import dev.kcoap.cose.CoseKey
import dev.kcoap.cose.CoseKeyType
import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.crypto.CryptoBackend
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
import dev.kcoap.edhoc.oscore.EdhocClientHandshake
import dev.kcoap.edhoc.oscore.PeerSecurity
import dev.kcoap.log.LoggerFactory
import dev.kcoap.oscore.EphemeralSequenceNumberStore
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.oscore.SecurityContextParameters
import java.nio.ByteBuffer

/** The credentials of EDHOC, one for all clients and one for the server, and the pre-shared contexts of OSCORE. */
class Keys private constructor(
    val crypto: CryptoBackend,
    val initiator: EdhocInitiatorConfig,
    val responder: EdhocResponderConfig,
) {
    /**
     * The two sides of the pre-shared context of client [number]. Its IDs have four bytes; those EDHOC chooses are
     * shorter, so the two kinds never meet.
     */
    suspend fun oscorePair(number: Int): Pair<SecurityContext, SecurityContext> {
        val clientId = ByteBuffer.allocate(4).putInt(number).array()
        val serverId = byteArrayOf(0x73)
        suspend fun derive(sender: ByteArray, recipient: ByteArray) = SecurityContext.derive(
            SecurityContextParameters(
                masterSecret = ByteArray(16) { (it * 7 + number).toByte() },
                senderId = sender,
                recipientId = recipient,
            ),
            crypto,
            EphemeralSequenceNumberStore(),
        )
        return derive(clientId, serverId) to derive(serverId, clientId)
    }

    /**
     * Runs EDHOC over [client] with [server] and has [security] use its result; message_3 goes with the first request
     * if [combined].
     */
    suspend fun handshake(
        client: CoapClient,
        server: CoapUri,
        security: PeerSecurity,
        combined: Boolean,
        loggers: LoggerFactory,
    ) {
        val handshake = EdhocClientHandshake.over(client, server, initiator, crypto, loggerFactory = loggers)
        val (session, protection) = if (combined) {
            handshake.runCombined().let { it.session to (it.security as ClientMessageSecurity) }
        } else {
            handshake.run().let { it to (OscoreClient(it.oscore) as ClientMessageSecurity) }
        }
        security.install(client, server, protection)
        session.edhoc.destroy()
    }

    companion object {
        suspend fun create(): Keys {
            val crypto = DefaultCryptoBackend()
            val client = credential(crypto, "device", 1)
            val server = credential(crypto, "server", 2)
            val initiator = EdhocInitiatorConfig(
                method = EdhocMethod.SIGNATURE_SIGNATURE,
                cipherSuites = listOf(CipherSuite.SUITE_0),
                credentials = listOf(client),
                credentialResolver = TrustedCredentials(crypto, listOf(server.credential)),
            )
            val responder = EdhocResponderConfig(
                methods = setOf(EdhocMethod.SIGNATURE_SIGNATURE),
                cipherSuites = listOf(CipherSuite.SUITE_0),
                credentials = listOf(server),
                credentialResolver = TrustedCredentials(crypto, listOf(client.credential)),
            )
            return Keys(crypto, initiator, responder)
        }

        private suspend fun credential(crypto: CryptoBackend, subject: String, kid: Byte): LocalCredential {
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
