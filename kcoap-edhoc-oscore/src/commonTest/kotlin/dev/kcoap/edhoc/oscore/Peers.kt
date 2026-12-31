package dev.kcoap.edhoc.oscore

import dev.kcoap.cose.CoseCurve
import dev.kcoap.cose.CoseKey
import dev.kcoap.cose.CoseKeyType
import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.edhoc.AuthenticationCredential
import dev.kcoap.edhoc.AuthenticationKind
import dev.kcoap.edhoc.CipherSuite
import dev.kcoap.edhoc.ConnectionIdentifierProvider
import dev.kcoap.edhoc.CredentialIdentifier
import dev.kcoap.edhoc.CredentialResolver
import dev.kcoap.edhoc.EadHandler
import dev.kcoap.edhoc.EdhocInitiatorConfig
import dev.kcoap.edhoc.EdhocMethod
import dev.kcoap.edhoc.EdhocResponderConfig
import dev.kcoap.edhoc.EphemeralKeySource
import dev.kcoap.edhoc.LocalCredential
import dev.kcoap.edhoc.TrustedCredentials

/** An `addressVerificationThreshold` that no server of a test reaches: it never asks for a verified address. */
internal const val NEVER: Int = Int.MAX_VALUE

/**
 * A client and a server that trust each other's CCS credentials: Ed25519 for EDHOC method 0 ([create]), or
 * X25519 for method 3 ([staticDiffieHellman]).
 */
internal class Peers private constructor(
    val client: LocalCredential,
    val server: LocalCredential,
    private val method: EdhocMethod,
    private val backend: CryptoBackend,
) {
    fun initiatorConfig(
        suites: List<CipherSuite> = listOf(CipherSuite.SUITE_0),
        connectionIdentifiers: ConnectionIdentifierProvider = ConnectionIdentifierProvider.Random,
        ephemeralKeys: EphemeralKeySource = EphemeralKeySource.Random,
        eadHandler: EadHandler = EadHandler.None,
        credentialResolver: CredentialResolver = trusting(server),
    ) = EdhocInitiatorConfig(
        method = method,
        cipherSuites = suites,
        credentials = listOf(client),
        credentialResolver = credentialResolver,
        eadHandler = eadHandler,
        connectionIdentifiers = connectionIdentifiers,
        ephemeralKeys = ephemeralKeys,
    )

    fun responderConfig(
        suites: List<CipherSuite> = listOf(CipherSuite.SUITE_0),
        eadHandler: EadHandler = EadHandler.None,
        ephemeralKeys: EphemeralKeySource = EphemeralKeySource.Random,
        credentialResolver: CredentialResolver = trustingClient(),
        connectionIdentifiers: ConnectionIdentifierProvider = ConnectionIdentifierProvider.Random,
    ) = EdhocResponderConfig(
        methods = setOf(method),
        cipherSuites = suites,
        credentials = listOf(server),
        credentialResolver = credentialResolver,
        connectionIdentifiers = connectionIdentifiers,
        eadHandler = eadHandler,
        ephemeralKeys = ephemeralKeys,
    )

    /** What the server trusts: the client's credential. */
    fun trustingClient(): CredentialResolver = trusting(client)

    /** Trusts [peer]'s credential, under the identifier it sends. */
    private fun trusting(peer: LocalCredential): CredentialResolver {
        if (peer.identifier is CredentialIdentifier.KeyId) return TrustedCredentials(backend, listOf(peer.credential))
        return CredentialResolver { if (it == peer.identifier) listOf(peer.credential) else emptyList() }
    }

    companion object {
        suspend fun create(backend: CryptoBackend): Peers = Peers(
            credential(backend, "client", byteArrayOf(0x0c), AuthenticationKind.SIGNATURE),
            credential(backend, "server", byteArrayOf(0x05), AuthenticationKind.SIGNATURE),
            EdhocMethod.SIGNATURE_SIGNATURE,
            backend,
        )

        /**
         * As [create], with credentials named by a thumbprint (`x5t`), which makes a message_3 of 90 bytes instead of
         * 77, as in RFC 9529 §2.3. The credentials are CCSs all the same: only the size counts here.
         */
        suspend fun withThumbprints(backend: CryptoBackend): Peers {
            fun LocalCredential.named(fill: Byte) = LocalCredential.signature(
                credential, CredentialIdentifier.X509Thumbprint(CredentialIdentifier.SHA_256_64, ByteArray(8) { fill }), privateKey,
            )
            val peers = create(backend)
            return Peers(peers.client.named(1), peers.server.named(2), EdhocMethod.SIGNATURE_SIGNATURE, backend)
        }

        /** As [create], with the signature keys that [suite] takes. */
        suspend fun signing(backend: CryptoBackend, suite: CipherSuite): Peers {
            suspend fun credential(subject: String, id: Byte): LocalCredential {
                val pair = backend.generateKeyPair(suite.signature.keyType)
                val kid = byteArrayOf(id)
                val key = when (suite.signature) {
                    SignatureAlgorithm.EDDSA -> CoseKey(CoseKeyType.OKP, CoseCurve.ED25519, pair.publicKey, kid = kid)
                    SignatureAlgorithm.ES256 -> ec2(CoseCurve.P_256, pair.publicKey, kid)
                    SignatureAlgorithm.ES384 -> ec2(CoseCurve.P_384, pair.publicKey, kid)
                    else -> CoseKey(
                        CoseKeyType.AKP, null, pair.publicKey, kid = kid, algorithm = suite.signature.coseId,
                    )
                }
                val credential = AuthenticationCredential.ccs(CwtClaimsSet(subject, key))
                return LocalCredential.signature(credential, CredentialIdentifier.KeyId(kid), pair.privateKey)
            }
            return of(credential("client", 0x0c), credential("server", 0x05), backend)
        }

        /** [point] is `04 || x || y`. */
        private fun ec2(curve: CoseCurve, point: ByteArray, kid: ByteArray): CoseKey {
            val length = (point.size - 1) / 2
            val x = point.copyOfRange(1, 1 + length)
            return CoseKey(CoseKeyType.EC2, curve, x, point.copyOfRange(1 + length, point.size), kid = kid)
        }

        /** Peers with the given credentials that sign, for suites [create]'s do not fit. */
        fun of(client: LocalCredential, server: LocalCredential, backend: CryptoBackend): Peers =
            Peers(client, server, EdhocMethod.SIGNATURE_SIGNATURE, backend)

        /** Method 3: the Responder keeps its ephemeral key Y until message_3, for G_IY (RFC 9528 §4.1.1.3). */
        suspend fun staticDiffieHellman(backend: CryptoBackend): Peers = Peers(
            credential(backend, "client", byteArrayOf(0x0c), AuthenticationKind.STATIC_DH),
            credential(backend, "server", byteArrayOf(0x05), AuthenticationKind.STATIC_DH),
            EdhocMethod.STATIC_DH_STATIC_DH,
            backend,
        )

        private suspend fun credential(
            backend: CryptoBackend,
            subject: String,
            kid: ByteArray,
            kind: AuthenticationKind,
        ): LocalCredential {
            val (type, curve) = when (kind) {
                AuthenticationKind.SIGNATURE -> KeyType.ED25519 to CoseCurve.ED25519
                AuthenticationKind.STATIC_DH -> KeyType.X25519 to CoseCurve.X25519
            }
            val pair = backend.generateKeyPair(type)
            val key = CoseKey(CoseKeyType.OKP, curve, pair.publicKey, kid = kid)
            return LocalCredential(
                AuthenticationCredential.ccs(CwtClaimsSet(subject, key)),
                CredentialIdentifier.KeyId(kid),
                pair.privateKey,
                kind,
            )
        }
    }
}
