package dev.kcoap.edhoc

import dev.kcoap.common.KcoapException
import dev.kcoap.cose.CwtValidation
import dev.kcoap.cose.CwtValidator
import dev.kcoap.crypto.CertificateValidation
import dev.kcoap.crypto.CertificateValidator
import dev.kcoap.crypto.CryptoBackend
import kotlin.coroutines.cancellation.CancellationException

/**
 * Turns a received ID_CRED_x into the peer's authentication credential (RFC 9528 §5.3.3 step 5, §5.4.3
 * step 5). This is where the application decides whom it trusts: return only credentials it is willing
 * to authenticate (RFC 9528 Appendix D).
 *
 * The result is a list because 'kid' values need not be unique: RFC 9528 §3.5.3 says applications MUST
 * NOT assume they are, so EDHOC tries every candidate until one verifies. An empty list means no trusted
 * credential: EDHOC answers with error code 3 for a reference it cannot resolve ('kid', 'x5t') and with
 * error code 1 otherwise, since code 3 must not be used for unsupported identifier types (RFC 9528 §6.4).
 * Throw an [EdhocException] to answer with a specific error.
 *
 * What the peer learns from the answer:
 * - Error code 3 tells it whether a 'kid' or 'x5t' reference is known here. That is the interoperable
 *   behaviour of RFC 9528 §6.4, so it stays on. A resolver that considers it sensitive throws
 *   `EdhocException(EdhocError.unspecified("Authentication failed"), reason)` instead of returning an
 *   empty list: the answer to every other authentication failure.
 * - An untrusted credential sent by value, a trusted one that does not fit the cipher suite or whose key is damaged, a
 *   rejected certificate chain or CWT and a signature or MAC that does not verify all get that same error code 1
 *   "Authentication failed"; [EdhocException.message] keeps the reason for this side's logs. [TrustedCredentials]
 *   answers a certificate it cannot read the same way. A resolver that calls [CredentialIdentifier.Kccs.credential],
 *   [CredentialIdentifier.Kcwt.credential] or [CredentialIdentifier.X509Chain.endEntityCredential] itself turns their
 *   exceptions into an [EdhocException], or into an empty list.
 * - Response timing can still tell a trusted credential from an untrusted one, because only a trusted
 *   one gets its signature or MAC checked.
 *
 * A resolver that looks further away bounds its time itself. The [EdhocInitiator] and [EdhocResponder] pass every
 * `CancellationException` on, one from an expired `withTimeout` in the resolver included, so whoever drives them
 * tells it from the caller's own; kcoap-edhoc-oscore does, and answers it as a failure of its side.
 *
 * The lifetime of a CCS is the resolver's to check: nothing in kcoap enforces its `exp` and `nbf` claims.
 * [dev.kcoap.cose.CwtClaimsSet] shows how. For a CWT, [dev.kcoap.cose.TrustedIssuers] checks them.
 */
public fun interface CredentialResolver {
    /**
     * The trusted credentials [identifier] may refer to, most likely first.
     *
     * @throws EdhocException to answer the peer with a specific error.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun resolve(identifier: CredentialIdentifier): List<AuthenticationCredential>
}

/**
 * A [CredentialResolver] over credentials that are trusted themselves and, with a [certificateValidator] or a
 * [cwtValidator], over certificates and tokens that a trusted authority issued:
 *
 * - `kid` matches credentials whose [AuthenticationCredential.kid] equals it, and those of the [knownCwts] that
 *   [cwtValidator] accepts;
 * - `x5t` matches X.509 credentials whose thumbprint equals it, or else the end-entity certificate of one of the
 *   [certificateChains], when [certificateValidator] accepts that chain;
 * - `kccs` is accepted when an identical CCS is trusted (raw public keys are their own trust anchors,
 *   RFC 9528 Appendix D.3);
 * - `kcwt` is accepted when the identical CWT is trusted, or else when [cwtValidator] accepts it;
 * - `x5chain` is accepted when its end-entity certificate is trusted, or else when [certificateValidator]
 *   accepts the chain.
 *
 * To accept certificates from an authority, pass a validator with the authority's certificate and the peer it expects:
 *
 * ```
 * val validator = X509PathValidator(
 *     crypto = crypto,
 *     trustAnchors = listOf(X509Certificate.parse(fleetRootDer)),
 *     identity = ExpectedIdentity.dnsName("gateway.example.com"),
 * )
 * val resolver = TrustedCredentials(crypto, credentials = emptyList(), certificateValidator = validator)
 * ```
 *
 * And to accept CBOR Web Tokens from an issuer, a validator with the issuer's public key:
 *
 * ```
 * val validator = TrustedIssuers(
 *     crypto,
 *     issuers = listOf(CwtIssuer("fleet.example", issuerPublicKey)),
 *     audience = "gateway.example",
 *     subject = ExpectedSubject { claims -> claims.subject in inventory },
 * )
 * val resolver = TrustedCredentials(crypto, credentials = emptyList(), cwtValidator = validator)
 * ```
 *
 * What is trusted with and without a [certificateValidator]:
 * - Without one, only the pinned credentials are trusted. A chain whose end-entity certificate is not
 *   pinned fails closed.
 * - With one, every chain it accepts authenticates. [X509PathValidator][dev.kcoap.crypto.x509.X509PathValidator] asks
 *   for the identity it expects; with `ExpectedIdentity.NotChecked`, or another validator, the application authorizes
 *   afterwards, on [EdhocSession.peerCredential] (its [AuthenticationCredential.certificate]).
 * - A pinned certificate is trusted because it is configured here: its validity period, its issuer and its extensions
 *   are not checked. Only its keyUsage is, against the method of the session.
 *
 * The same goes for CWTs and [cwtValidator]. The claims that it accepted are in
 * [AuthenticationCredential.verifiedClaims] of [EdhocSession.peerCredential], for the application to authorize on. A
 * pinned CWT is trusted as it is: neither its signature nor its times are checked, and it has no such claims.
 *
 * @param credentials what is trusted as it is.
 * @param certificateValidator decides on the certificates that are not in [credentials].
 * @param certificateChains certificates the peers refer to by `x5t` instead of sending them, each as DER with the end
 *   entity first. Being in this list makes a chain known, not trusted: [certificateValidator] decides on it, at each
 *   use, as if the peer had sent it.
 * @param cwtValidator decides on the CWTs that are not in [credentials], such as [dev.kcoap.cose.TrustedIssuers]. **It
 *   is asked at the handshake only**: a session, and the OSCORE context that comes out of it, does not end when the
 *   token expires. `ExpiringContexts` of kcoap-edhoc-oscore ends the contexts of a server then.
 * @param knownCwts tokens the peers refer to by the `kid` of their COSE_Key instead of sending them. Being in this list
 *   makes a token known, not trusted: [cwtValidator] decides on it at each use.
 * @throws IllegalArgumentException when there are [certificateChains] but no [certificateValidator], or an empty one;
 *   or [knownCwts] but no [cwtValidator], or one of them without a `kid` in its COSE_Key.
 * @throws dev.kcoap.cbor.CborException when one of the [knownCwts] cannot be read.
 */
public class TrustedCredentials
@Throws(KcoapException::class)
constructor(
    private val crypto: CryptoBackend,
    credentials: List<AuthenticationCredential>,
    private val certificateValidator: CertificateValidator? = null,
    certificateChains: List<List<ByteArray>> = emptyList(),
    private val cwtValidator: CwtValidator? = null,
    knownCwts: List<ByteArray> = emptyList(),
) : CredentialResolver {
    // One that was the peer's in an earlier session is only pinned here, so what was checked then is not taken over.
    private val trusted = credentials.map { if (it.verifiedClaims == null) it else it.withVerifiedClaims(null) }
    private val knownChains = certificateChains.map { chain -> chain.map { it.copyOf() } }
    private val knownTokens = knownCwts.map(AuthenticationCredential::cwt)

    init {
        require(knownChains.isEmpty() || certificateValidator != null) {
            "Certificate chains are not trusted without a CertificateValidator"
        }
        require(knownChains.none { it.isEmpty() }) { "A certificate chain needs an end-entity certificate" }
        require(knownTokens.isEmpty() || cwtValidator != null) { "CWTs are not trusted without a CwtValidator" }
        require(knownTokens.all { it.kid != null }) { "A CWT is found by the kid of its COSE_Key, and one has none" }
    }

    override suspend fun resolve(identifier: CredentialIdentifier): List<AuthenticationCredential> =
        when (identifier) {
            is CredentialIdentifier.KeyId -> resolveKeyId(identifier.kid)
            is CredentialIdentifier.X509Thumbprint -> resolveThumbprint(identifier)
            is CredentialIdentifier.Kccs -> {
                // The bytes decide, so a key kcoap cannot use is one that nobody trusts, and needs no reading.
                val offered = identifier.claimsSet.encoded
                trusted.filter { it.encoded.contentEquals(offered) }
            }
            is CredentialIdentifier.Kcwt -> resolveCwt(identifier.token)
            is CredentialIdentifier.X509Chain -> resolveChain(identifier)
            is CredentialIdentifier.Other -> emptyList()
        }

    private suspend fun resolveThumbprint(
        identifier: CredentialIdentifier.X509Thumbprint,
    ): List<AuthenticationCredential> {
        val pinned = trusted.filter { credential ->
            credential.certificate?.let { identifier.matches(crypto, it.encoded) } == true
        }
        if (pinned.isNotEmpty() || certificateValidator == null) return pinned
        // A thumbprint may be cut to 64 bits, so several chains can match, and EDHOC tries what is returned in turn.
        return acceptedOf(knownChains.filter { identifier.matches(crypto, it.first()) }) { chain ->
            validated(certificateValidator, chain)
        }
    }

    /**
     * A `kid` is not unique (RFC 9528 §3.5.3), so a token that is refused hides neither a pinned credential nor another
     * token with the same one.
     */
    private suspend fun resolveKeyId(kid: ByteArray): List<AuthenticationCredential> {
        val pinned = trusted.filter { it.hasKid(kid) }
        if (cwtValidator == null) return pinned
        return acceptedOf(knownTokens.filter { it.hasKid(kid) }, pinned) { validated(cwtValidator, it) }
    }

    private suspend fun resolveCwt(token: ByteArray): List<AuthenticationCredential> {
        val pinned = trusted.filter { it.encoded.contentEquals(token) }
        if (pinned.isNotEmpty() || cwtValidator == null) return pinned
        val credential = try {
            AuthenticationCredential.cwt(token)
        } catch (e: IllegalArgumentException) {
            throw EdhocException.authenticationFailed("The CWT has a key that EDHOC cannot use", e)
        }
        return listOf(validated(cwtValidator, credential))
    }

    /**
     * The [pinned] and those of [candidates] that [validate] accepts. When nothing is left, the last refusal is thrown.
     */
    private suspend fun <T> acceptedOf(
        candidates: List<T>,
        pinned: List<AuthenticationCredential> = emptyList(),
        validate: suspend (T) -> AuthenticationCredential,
    ): List<AuthenticationCredential> {
        var failure: EdhocException? = null
        val accepted = pinned + candidates.mapNotNull { candidate ->
            try {
                validate(candidate)
            } catch (e: EdhocException) {
                failure = e
                null
            }
        }
        if (accepted.isEmpty()) failure?.let { throw it }
        return accepted
    }

    /** [credential], a CWT, with the claims that [validator] accepted, which have to be its own. */
    private suspend fun validated(
        validator: CwtValidator,
        credential: AuthenticationCredential,
    ): AuthenticationCredential {
        val claims = when (val answer = validator.validate(credential.encoded)) {
            is CwtValidation.Trusted -> answer.claims
            // As for a certificate: the detail is for this side's log, and the peer gets the same error as always.
            is CwtValidation.Refused -> throw EdhocException.authenticationFailed("CWT not trusted: ${answer.detail}")
        }
        if (!claims.encoded.contentEquals(credential.claimsSet?.encoded)) {
            throw EdhocException.authenticationFailed("The CWT validator answered for another token")
        }
        return credential.withVerifiedClaims(claims)
    }

    private suspend fun resolveChain(chain: CredentialIdentifier.X509Chain): List<AuthenticationCredential> {
        val certificates = chain.certificates
        val pinned = trusted.filter { it.certificate?.encoded.contentEquals(certificates.first()) }
        if (pinned.isNotEmpty() || certificateValidator == null) return pinned
        return listOf(validated(certificateValidator, certificates))
    }

    /** The end entity of [chain] as [validator] returned it, so that what authenticates is what was validated. */
    private suspend fun validated(validator: CertificateValidator, chain: List<ByteArray>): AuthenticationCredential {
        val certificate = when (val answer = validator.validate(chain)) {
            is CertificateValidation.Trusted -> answer.certificate
            // The detail goes into the message, which is what kcoap logs; the peer gets the same error as always.
            is CertificateValidation.Refused ->
                throw EdhocException.authenticationFailed("Certificate chain not trusted: ${answer.detail}")
        }
        if (!certificate.encoded.contentEquals(chain.first())) {
            throw EdhocException.authenticationFailed("The certificate validator answered for another certificate")
        }
        return AuthenticationCredential.x509(certificate.encoded)
    }
}
