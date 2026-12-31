package dev.kcoap.edhoc

import dev.kcoap.cbor.CborWriter
import dev.kcoap.common.KcoapException
import dev.kcoap.common.toHex
import dev.kcoap.cose.CoseKey
import dev.kcoap.cose.CoseKeyType
import dev.kcoap.cose.Cwt
import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.isEd25519KeyOfLowOrder
import dev.kcoap.crypto.x509.CertificateFormatException
import dev.kcoap.crypto.x509.KeyUsage
import dev.kcoap.crypto.x509.X509Certificate

/**
 * An authentication credential, CRED_I or CRED_R (RFC 9528 §3.5.2): the exact CBOR item EDHOC hashes and
 * MACs, together with the authentication public key it carries.
 *
 * - X.509: CRED_x is the DER certificate as a CBOR byte string (RFC 9360), parsed by kcoap-crypto's
 *   [X509Certificate]. Use [x509]. A keyUsage extension restricts what it authenticates with: digitalSignature is
 *   needed for signatures and keyAgreement for static DH (Appendix D.1).
 * - CCS: CRED_x is the untagged CWT Claims Set with a COSE_Key in its 'cnf' claim; a raw public key is a
 *   CCS too. Use [ccs]; the bytes are kept as given, never re-encoded (RFC 9528 §3.5.2).
 * - CWT: CRED_x is the untagged CWT (RFC 8392), such a claims set with the signature or MAC of an issuer. Use [cwt].
 *
 * C509 certificates are not supported.
 */
public class AuthenticationCredential private constructor(
    encoded: ByteArray,
    /** The type of the authentication key. */
    public val keyType: KeyType,
    publicKey: ByteArray,
    kid: ByteArray?,
    /** The certificate, for X.509 credentials. */
    public val certificate: X509Certificate?,
    /**
     * What a CCS or a CWT claims. **It does not say who vouches for it**: anybody can write a CCS, and a CWT looks the
     * same before its signature is checked. To decide what a peer may do, use [verifiedClaims], or compare the whole
     * credential with those you know.
     */
    public val claimsSet: CwtClaimsSet?,
    private val isCwt: Boolean = false,
    /**
     * The claims of a CWT that a [dev.kcoap.cose.CwtValidator] of this side accepted for this session: what its issuer
     * vouches for. [TrustedCredentials] sets it.
     *
     * Null for every other credential. That includes a CWT that is trusted because it is configured here, whose
     * signature and times nobody checks. So a rule on these claims lets nobody pass by mistake.
     */
    public val verifiedClaims: CwtClaimsSet? = null,
) {
    private val encodedBytes = encoded.copyOf()
    private val publicKeyBytes = publicKey.copyOf()
    private val kidBytes = kid?.copyOf()

    /** CRED_x: the CBOR item that enters MAC_2/MAC_3, the signatures and TH_3/TH_4. */
    public val encoded: ByteArray get() = encodedBytes.copyOf()

    /** The authentication public key in the raw encoding of [keyType]. */
    public val publicKey: ByteArray get() = publicKeyBytes.copyOf()

    /**
     * The key identifier this credential is known by, for ID_CRED_x = { 4 : kid } (RFC 9528 §3.5.3): the
     * COSE_Key 'kid' of a CCS or CWT, or the one given to [x509].
     */
    public val kid: ByteArray? get() = kidBytes?.copyOf()

    /** Whether the key can verify [algorithm] signatures. */
    internal fun canVerify(algorithm: SignatureAlgorithm): Boolean = keyType == algorithm.keyType

    /**
     * Whether the credential lets a peer use its key for [kind]. The keyUsage of a certificate (RFC 5280 §4.2.1.3, RFC
     * 9528 Appendix D.1) and the `key_ops` and the `alg` of a COSE_Key can forbid it. Each signature key has one
     * algorithm in EDHOC. Static DH has none in COSE: its suites name a curve, and COSE's ECDH-SS algorithms derive
     * keys in another way (RFC 9053 §6.3.1), so a key with an `alg` is for something else.
     *
     * An Ed25519 key of low order is for nothing: anybody can write signatures that verify under it, so whoever copied
     * the credential could use it.
     */
    internal fun permits(kind: AuthenticationKind): Boolean {
        if (keyType == KeyType.ED25519 && isEd25519KeyOfLowOrder(publicKeyBytes)) return false
        val usages = certificate?.keyUsage
        val needed = if (kind == AuthenticationKind.SIGNATURE) KeyUsage.DIGITAL_SIGNATURE else KeyUsage.KEY_AGREEMENT
        if (usages != null && needed !in usages) return false
        val claims = claimsSet ?: return true
        // Neither ccs() and cwt() nor a received identifier let claims without a key through. If they did, such claims
        // would permit nothing.
        val key = claims.confirmationKey ?: return false
        return when (kind) {
            AuthenticationKind.SIGNATURE -> {
                val algorithm = SignatureAlgorithm.entries.firstOrNull { it.keyType == keyType }
                key.permitsVerification && (algorithm == null || key.permitsAlgorithm(algorithm))
            }
            AuthenticationKind.STATIC_DH -> key.permitsKeyAgreement && key.algorithm == null
        }
    }

    /** This CWT, of which a validator accepted the [claims], or none did. */
    internal fun withVerifiedClaims(claims: CwtClaimsSet?): AuthenticationCredential = AuthenticationCredential(
        encodedBytes, keyType, publicKeyBytes, kidBytes, certificate, claimsSet, isCwt, verifiedClaims = claims,
    )

    internal fun hasKid(candidate: ByteArray): Boolean = kidBytes?.contentEquals(candidate) == true

    override fun equals(other: Any?): Boolean =
        other is AuthenticationCredential && encodedBytes.contentEquals(other.encodedBytes) &&
            kidBytes.contentEquals(other.kidBytes)

    override fun hashCode(): Int = encodedBytes.contentHashCode()

    override fun toString(): String {
        val kind = when {
            certificate != null -> "X.509"
            isCwt -> "CWT"
            else -> "CCS"
        }
        return "AuthenticationCredential($kind, $keyType${kidBytes?.let { ", kid=${it.toHex()}" } ?: ""})"
    }

    public companion object {
        /**
         * An X.509 credential from its DER encoding.
         *
         * @param kid the identifier to match ID_CRED_x = { 4 : kid } against, if the deployment uses one.
         * @throws CertificateFormatException when the certificate cannot be parsed or its key is not one
         *   kcoap supports, for a certificate of this endpoint as for one a peer sent in `x5chain`.
         */
        @Throws(KcoapException::class)
        public fun x509(der: ByteArray, kid: ByteArray? = null): AuthenticationCredential {
            val certificate = X509Certificate.parse(der)
            val encoded = CborWriter().writeBytes(der).toByteArray()
            return AuthenticationCredential(encoded, certificate.keyType, certificate.publicKey, kid, certificate, null)
        }

        /**
         * A CCS credential. Its [CwtClaimsSet.encoded] bytes become CRED_x, so a claims set decoded from
         * received or provisioned bytes keeps exactly those bytes. A `key_ops` in the COSE_Key (RFC 9052 §7.1)
         * restricts what the credential authenticates with: "verify" is needed for signatures, and none or
         * "derive key" / "derive bits" for static DH. So does an `alg`: a key that signs has that of its curve, such as
         * EdDSA or Ed25519 (RFC 9864), and one for static DH has none.
         *
         * @throws IllegalArgumentException when [claimsSet] has no COSE_Key in its 'cnf' claim (RFC 9528 §3.5.3.1), or
         *   one that is not an authentication key kcoap supports.
         */
        public fun ccs(claimsSet: CwtClaimsSet): AuthenticationCredential {
            val key = requireNotNull(claimsSet.confirmationKey) { "A CCS credential needs a COSE_Key in its cnf claim" }
            return AuthenticationCredential(
                claimsSet.encoded, keyTypeOf(key), key.rawPublicKey(), key.kid, null, claimsSet,
            )
        }

        /**
         * A CCS credential from its encoding, which becomes CRED_x unchanged.
         *
         * @throws dev.kcoap.cbor.CborException when [encoded] cannot be read.
         * @throws IllegalArgumentException as the overload for a [CwtClaimsSet] does.
         */
        @Throws(KcoapException::class, IllegalArgumentException::class)
        public fun ccs(encoded: ByteArray): AuthenticationCredential = ccs(CwtClaimsSet.decode(encoded))

        /**
         * A CWT credential (RFC 8392), as an issuer gave it out, for example with [dev.kcoap.cose.Cwt.sign]. CRED_x is
         * [token] without its tags, and otherwise unchanged. The `key_ops` and `alg` of its COSE_Key restrict it as
         * they do a CCS.
         *
         * The signature is not checked here: an endpoint knows its own token. One of a peer is trusted when
         * [TrustedCredentials] says so.
         *
         * @throws dev.kcoap.cbor.CborException when [token] cannot be read, which an encrypted one cannot.
         * @throws IllegalArgumentException when it has no COSE_Key in its 'cnf' claim (RFC 9528 §3.5.3.1), or one that
         *   is not an authentication key kcoap supports.
         */
        @Throws(KcoapException::class, IllegalArgumentException::class)
        public fun cwt(token: ByteArray): AuthenticationCredential {
            val claims = Cwt.unverifiedClaims(token)
            val key = requireNotNull(claims.confirmationKey) { "A CWT credential needs a COSE_Key in its cnf claim" }
            return AuthenticationCredential(
                Cwt.untagged(token), keyTypeOf(key), key.rawPublicKey(), key.kid, null, claims, isCwt = true,
            )
        }

        private fun keyTypeOf(key: CoseKey): KeyType = when (key.keyType) {
            CoseKeyType.OKP, CoseKeyType.EC2 -> key.curve!!.keyType
            CoseKeyType.AKP -> when (key.algorithm) {
                SignatureAlgorithm.ML_DSA_44.coseId -> KeyType.ML_DSA_44
                SignatureAlgorithm.ML_DSA_65.coseId -> KeyType.ML_DSA_65
                SignatureAlgorithm.ML_DSA_87.coseId -> KeyType.ML_DSA_87
                else -> throw IllegalArgumentException("Unsupported AKP algorithm ${key.algorithm}")
            }
        }
    }
}
