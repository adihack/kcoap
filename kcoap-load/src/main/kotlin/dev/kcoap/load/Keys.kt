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
            val client = credential(crypto, "device", 1, DEVICE_KEY)
            val server = credential(crypto, "server", 2, SERVER_KEY)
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

        /** [pair] is a private key and its public key, one after the other. */
        private suspend fun credential(
            crypto: CryptoBackend,
            subject: String,
            kid: Byte,
            pair: String,
        ): LocalCredential {
            val (private, public) = pair.hexToByteArray().let { it.copyOf(32) to it.copyOfRange(32, 64) }
            val keys = crypto.importKeyPair(KeyType.ED25519, private, public)
            val key = CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, keys.publicKey, kid = byteArrayOf(kid))
            return LocalCredential(
                AuthenticationCredential.ccs(CwtClaimsSet(subject, key)),
                CredentialIdentifier.KeyId(byteArrayOf(kid)),
                keys.privateKey,
                AuthenticationKind.SIGNATURE,
            )
        }

        // The keys of RFC 8032 §7.1, tests 1 and 2: known to everybody, and the same in the server's process as in that
        // of its clients.
        private const val DEVICE_KEY = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60" +
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        private const val SERVER_KEY = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb" +
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    }
}
