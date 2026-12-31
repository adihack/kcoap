package dev.kcoap.edhoc.oscore.interop

import dev.kcoap.common.hexToBytes
import dev.kcoap.cose.CoseCurve
import dev.kcoap.cose.CoseKey
import dev.kcoap.cose.CoseKeyType
import dev.kcoap.cose.Cwt
import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.KeyPair
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SoftwarePrivateKey
import dev.kcoap.edhoc.AuthenticationCredential
import dev.kcoap.edhoc.AuthenticationKind
import dev.kcoap.edhoc.CredentialIdentifier
import dev.kcoap.edhoc.LocalCredential
import java.security.MessageDigest
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours

/**
 * One side of an EDHOC handshake with a foreign peer: a fresh key pair and a credential for it, as kcoap uses it
 * ([local]) and with the raw private key ([secret]) that goes into the peer's configuration. The credential is a CCS
 * (RFC 9528 §3.5.2), an X.509 certificate, or a CWT of the issuer that has the public key [issuer].
 */
internal class PeerIdentity private constructor(
    val local: LocalCredential,
    val key: CoseKey,
    val secret: ByteArray,
    val issuer: CoseKey?,
) {
    val credential: AuthenticationCredential get() = local.credential

    /** ID_CRED_x that names the credential: `{ 4 : kid }` of a CCS or CWT, `{ 34 : x5t }` of a certificate. */
    private val byReference: CredentialIdentifier
        get() {
            val certificate = credential.certificate?.encoded
                ?: return CredentialIdentifier.KeyId(checkNotNull(credential.kid))
            // SHA-256/64, as in RFC 9529 §2.
            val hash = MessageDigest.getInstance("SHA-256").digest(certificate).copyOf(8)
            return CredentialIdentifier.X509Thumbprint(-15, hash)
        }

    /** ID_CRED_x that carries the credential (RFC 9528 §3.5.3): `{ 14 : CCS }`, `{ 13 : CWT }` or `{ 33 : x5chain }`. */
    private val byContent: CredentialIdentifier
        get() = credential.certificate?.let { CredentialIdentifier.X509Chain(listOf(it.encoded)) }
            ?: issuer?.let { CredentialIdentifier.Kcwt(credential.encoded) }
            ?: CredentialIdentifier.Kccs(checkNotNull(credential.claimsSet))

    /** Every ID_CRED_x by which a peer may name this identity, the one [local] uses first. */
    val identifiers: List<CredentialIdentifier>
        get() = listOf(byReference, byContent).sortedBy { it != local.identifier }

    /** The same identity that sends its credential instead of naming it. */
    val byValue: PeerIdentity
        get() {
            val sent = LocalCredential(credential, byContent, local.privateKey, local.authentication)
            return PeerIdentity(sent, key, secret, issuer)
        }

    companion object {
        const val ISSUER = "issuer.example"
        const val AUDIENCE = "peers.example"

        /** With an [issuer], a key pair on P-256, the credential is a CWT that it signs. */
        suspend fun create(
            crypto: CryptoBackend,
            name: String,
            kid: ByteArray,
            kind: AuthenticationKind = AuthenticationKind.STATIC_DH,
            type: KeyType = KeyType.P256,
            isX509: Boolean = false,
            issuer: KeyPair? = null,
        ): PeerIdentity {
            val pair = crypto.generateKeyPair(type)
            val public = pair.publicKey
            val key = if (type == KeyType.P256) {
                ec2(public, kid)
            } else {
                CoseKey(CoseKeyType.OKP, CoseCurve.entries.single { it.keyType == type }, public, kid = kid)
            }
            val credential = when {
                isX509 -> AuthenticationCredential.x509(Certificate.of(type, public, name))
                issuer != null -> AuthenticationCredential.cwt(tokenFor(name, key, issuer, crypto))
                else -> AuthenticationCredential.ccs(CwtClaimsSet(name, key))
            }
            val secret = (pair.privateKey as SoftwarePrivateKey).encoded()
            // The identifier is a placeholder, which byReference does not read.
            val local = LocalCredential(credential, CredentialIdentifier.KeyId(kid), pair.privateKey, kind)
            val issuerKey = issuer?.let { ec2(it.publicKey) }
            val named = PeerIdentity(local, key, secret, issuerKey).byReference
            val own = LocalCredential(credential, named, pair.privateKey, kind)
            return PeerIdentity(own, key, secret, issuerKey)
        }

        /** [point] is `04 || x || y` on P-256. */
        private fun ec2(point: ByteArray, kid: ByteArray? = null) = CoseKey(
            CoseKeyType.EC2, CoseCurve.P_256, point.copyOfRange(1, 33), point.copyOfRange(33, 65), kid,
        )

        private suspend fun tokenFor(name: String, key: CoseKey, issuer: KeyPair, crypto: CryptoBackend): ByteArray {
            val now = Clock.System.now()
            val claims =
                CwtClaimsSet(name, key, ISSUER, listOf(AUDIENCE), expirationTime = now + 1.hours, issuedAt = now)
            return Cwt.sign(claims, issuer.privateKey, crypto).encode()
        }
    }

    /** A DER certificate (RFC 5280) for a key, unsigned: both sides trust the certificate itself, not an issuer. */
    private object Certificate {
        private const val ECDSA_WITH_SHA256 = "2a8648ce3d040302"

        fun of(type: KeyType, publicKey: ByteArray, name: String): ByteArray {
            val algorithm = when (type) {
                KeyType.P256 -> sequence(oid("2a8648ce3d0201"), oid("2a8648ce3d030107"))
                KeyType.ED25519 -> sequence(oid("2b6570"))
                KeyType.X25519 -> sequence(oid("2b656e"))
                else -> error("No certificate for $type")
            }
            val validity = sequence(
                tlv(0x17, "260101000000Z".encodeToByteArray()),
                tlv(0x17, "360101000000Z".encodeToByteArray()),
            )
            val tbs = sequence(
                tlv(0xA0, tlv(0x02, byteArrayOf(2))), tlv(0x02, byteArrayOf(1)), sequence(oid(ECDSA_WITH_SHA256)),
                commonName("issuer"), validity, commonName(name), sequence(algorithm, bitString(publicKey)),
            )
            return sequence(tbs, sequence(oid(ECDSA_WITH_SHA256)), bitString(ByteArray(8)))
        }

        private fun commonName(name: String): ByteArray =
            sequence(tlv(0x31, sequence(oid("550403"), tlv(0x0C, name.encodeToByteArray()))))

        private fun sequence(vararg parts: ByteArray): ByteArray =
            tlv(0x30, parts.fold(ByteArray(0)) { all, part -> all + part })

        private fun oid(hex: String): ByteArray = tlv(0x06, hex.hexToBytes())

        private fun bitString(bytes: ByteArray): ByteArray = tlv(0x03, byteArrayOf(0) + bytes)

        private fun tlv(tag: Int, content: ByteArray): ByteArray {
            val length = when {
                content.size < 0x80 -> byteArrayOf(content.size.toByte())
                content.size < 0x100 -> byteArrayOf(0x81.toByte(), content.size.toByte())
                else -> byteArrayOf(0x82.toByte(), (content.size shr 8).toByte(), content.size.toByte())
            }
            return byteArrayOf(tag.toByte()) + length + content
        }
    }
}
