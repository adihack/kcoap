package dev.kcoap.edhoc

import dev.kcoap.crypto.CertificateValidation
import dev.kcoap.crypto.CertificateValidator
import dev.kcoap.crypto.CryptoBackend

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
 * - An untrusted credential sent by value, a trusted one that does not fit the cipher suite or whose key is
 *   damaged, a rejected certificate chain and a signature or MAC that does not verify all get that same error
 *   code 1 "Authentication failed"; [EdhocException.message] keeps the reason for this side's logs.
 *   [TrustedCredentials] answers a certificate it cannot read the same way. A resolver that calls
 *   [CredentialIdentifier.Kccs.credential] or [CredentialIdentifier.X509Chain.endEntityCredential] itself turns
 *   their exceptions into an [EdhocException], or into an empty list.
 * - Response timing can still tell a trusted credential from an untrusted one, because only a trusted
 *   one gets its signature or MAC checked.
 *
 * A resolver that looks further away bounds its time itself. The [EdhocInitiator] and [EdhocResponder] pass every
 * `CancellationException` on, one from an expired `withTimeout` in the resolver included, so whoever drives them
 * tells it from the caller's own; kcoap-edhoc-oscore does, and answers it as a failure of its side.
 *
 * The lifetime of a CCS is the resolver's to check: kcoap has no wall clock and does not enforce the `exp` and
 * `nbf` claims. [dev.kcoap.cose.CwtClaimsSet] shows how.
 */
public fun interface CredentialResolver {
    /** The trusted credentials [identifier] may refer to, most likely first. */
    public suspend fun resolve(identifier: CredentialIdentifier): List<AuthenticationCredential>
}

/**
 * A [CredentialResolver] over credentials that are trusted themselves and, with a [certificateValidator], over
 * certificates that a trusted authority issued:
 *
 * - `kid` matches credentials whose [AuthenticationCredential.kid] equals it;
 * - `x5t` matches X.509 credentials whose thumbprint equals it, or else the end-entity certificate of one of the
 *   [certificateChains], when [certificateValidator] accepts that chain;
 * - `kccs` is accepted when an identical CCS is trusted (raw public keys are their own trust anchors,
 *   RFC 9528 Appendix D.3);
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
 * What is trusted with and without a [certificateValidator]:
 * - Without one, only the pinned credentials are trusted. A chain whose end-entity certificate is not
 *   pinned fails closed.
 * - With one, every chain it accepts authenticates. [X509PathValidator][dev.kcoap.crypto.x509.X509PathValidator] asks
 *   for the identity it expects; with `ExpectedIdentity.NotChecked`, or another validator, the application authorizes
 *   afterwards, on [EdhocSession.peerCredential] (its [AuthenticationCredential.certificate]).
 * - A pinned certificate is trusted because it is configured here: its validity period, its issuer and its extensions
 *   are not checked. Only its keyUsage is, against the method of the session.
 *
 * @param credentials what is trusted as it is.
 * @param certificateValidator decides on the certificates that are not in [credentials].
 * @param certificateChains certificates the peers refer to by `x5t` instead of sending them, each as DER with the end
 *   entity first. Being in this list makes a chain known, not trusted: [certificateValidator] decides on it, at each
 *   use, as if the peer had sent it.
 * @throws IllegalArgumentException when there are [certificateChains] but no [certificateValidator], or an empty one.
 */
public class TrustedCredentials(
    private val crypto: CryptoBackend,
    credentials: List<AuthenticationCredential>,
    private val certificateValidator: CertificateValidator? = null,
    certificateChains: List<List<ByteArray>> = emptyList(),
) : CredentialResolver {
    private val trusted = credentials.toList()
    private val knownChains = certificateChains.map { chain -> chain.map { it.copyOf() } }

    init {
        require(knownChains.isEmpty() || certificateValidator != null) {
            "Certificate chains are not trusted without a CertificateValidator"
        }
        require(knownChains.none { it.isEmpty() }) { "A certificate chain needs an end-entity certificate" }
    }

    override suspend fun resolve(identifier: CredentialIdentifier): List<AuthenticationCredential> =
        when (identifier) {
            is CredentialIdentifier.KeyId -> trusted.filter { it.hasKid(identifier.kid) }
            is CredentialIdentifier.X509Thumbprint -> resolveThumbprint(identifier)
            is CredentialIdentifier.Kccs -> {
                // The bytes decide, so a key kcoap cannot use is one that nobody trusts, and needs no reading.
                val offered = identifier.claimsSet.encoded
                trusted.filter { it.encoded.contentEquals(offered) }
            }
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
        // A thumbprint may be cut to 64 bits, so more than one chain can match, and EDHOC tries what is returned in turn.
        var failure: EdhocException? = null
        val validated = knownChains.filter { identifier.matches(crypto, it.first()) }.mapNotNull { chain ->
            try {
                validated(certificateValidator, chain)
            } catch (e: EdhocException) {
                failure = e
                null
            }
        }
        if (validated.isEmpty()) failure?.let { throw it }
        return validated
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
