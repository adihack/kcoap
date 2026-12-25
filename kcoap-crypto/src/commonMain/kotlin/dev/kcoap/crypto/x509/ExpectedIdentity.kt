package dev.kcoap.crypto.x509

/**
 * Whom the certificate of a peer must name. An [X509PathValidator] needs one, because a valid path alone says no more
 * than that a trusted authority issued the certificate, to somebody: without this check every device with a certificate
 * of the same authority can pose as any other.
 *
 * - One known peer: [dnsName], [uri], [ipAddress] or [commonName].
 * - One of a set, such as the devices a server knows: a lambda that decides on the certificate, or [anyOf].
 * - Whoever has a certificate of the authority: [NotChecked], which says so where it is used.
 *
 * ```
 * val oneDevice = ExpectedIdentity.uri("urn:dev:mac:0024befffe804ff1")
 * val knownDevices = ExpectedIdentity { certificate -> certificate.subjectCommonName in inventory }
 * ```
 */
public fun interface ExpectedIdentity {
    /**
     * Whether [certificate] is the expected peer's. It is asked last, when the path is known to be valid, so everything
     * in the certificate is what its issuer vouches for.
     */
    public suspend fun matches(certificate: X509Certificate): Boolean

    public companion object {
        /**
         * The certificate has [name] as a dNSName in its subjectAltName. Upper and lower case are the same, and nothing
         * else is: a wildcard certificate matches no name (RFC 7925 §4.4.1), and the commonName is not looked at.
         *
         * @throws IllegalArgumentException when [name] is no domain name of letters, digits and hyphens. An
         *   internationalized one is given in its ASCII form (`xn--...`).
         */
        public fun dnsName(name: String): ExpectedIdentity {
            require(isDomainName(name)) { "Not a domain name: $name" }
            return NamedIdentity("the DNS name $name") { certificate ->
                // Both are ASCII, the one checked above and the other by the parser, so this is ASCII case folding.
                certificate.subjectAlternativeNames.any {
                    it is SubjectAlternativeName.DnsName && it.name.equals(name, ignoreCase = true)
                }
            }
        }

        /**
         * The certificate has [uri] as a uniformResourceIdentifier in its subjectAltName, character for character: a
         * `coaps` URI (RFC 7252 §9.1.3.3), or a device's `urn:dev:` name (RFC 9039).
         *
         * @throws IllegalArgumentException when [uri] has no scheme or is not ASCII.
         */
        public fun uri(uri: String): ExpectedIdentity {
            require(uri.indexOf(':') > 0 && uri.all { it in '!'..'~' }) { "Not an absolute URI: $uri" }
            return NamedIdentity("the URI $uri") { certificate ->
                certificate.subjectAlternativeNames.any { it is SubjectAlternativeName.Uri && it.uri == uri }
            }
        }

        /**
         * The certificate has [address] as an iPAddress in its subjectAltName.
         *
         * @param address 4 bytes for IPv4 or 16 for IPv6, in network byte order.
         * @throws IllegalArgumentException when it has another length.
         */
        public fun ipAddress(address: ByteArray): ExpectedIdentity {
            require(address.size == 4 || address.size == 16) { "An IP address has 4 or 16 bytes, not ${address.size}" }
            val expected = address.copyOf()
            return NamedIdentity("the address ${SubjectAlternativeName.IpAddress(expected)}") { certificate ->
                certificate.subjectAlternativeNames.any {
                    it is SubjectAlternativeName.IpAddress && it.address.contentEquals(expected)
                }
            }
        }

        /**
         * The certificate's subject has [name] as its only commonName, character for character. For device certificates
         * without a subjectAltName, whose commonName is an EUI-64 (RFC 7925 §4.4.2) or a serial number. Prefer the
         * others where the certificates allow it: a subjectAltName says what kind of name it is.
         *
         * @throws IllegalArgumentException when [name] is empty.
         */
        public fun commonName(name: String): ExpectedIdentity {
            require(name.isNotEmpty()) { "An empty common name identifies nobody" }
            return NamedIdentity("the common name $name") { it.subjectCommonName == name }
        }

        /** The certificate matches at least one of [identities]. */
        public fun anyOf(identities: Collection<ExpectedIdentity>): ExpectedIdentity {
            val expected = identities.toList()
            require(expected.isNotEmpty()) { "No peer is expected" }
            return NamedIdentity("any of ${expected.size} expected peers") { certificate ->
                expected.any { it.matches(certificate) }
            }
        }

        /**
         * Accepts every peer the trust anchors vouch for, whoever it is. Right only when that is the whole policy, or
         * when the application looks at the certificate afterwards, before it acts on what the peer sends.
         */
        public val NotChecked: ExpectedIdentity = NamedIdentity("any peer") { true }

        /** Labels of 1 to 63 letters, digits and inner hyphens, 253 characters in all (RFC 1034 §3.5, RFC 1123 §2.1). */
        private fun isDomainName(name: String): Boolean = name.length <= 253 && name.split('.').all { label ->
            label.length in 1..63 && label.first() != '-' && label.last() != '-' &&
                label.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '-' }
        }
    }
}

/** An identity that can say in a message whom it expects. */
internal class NamedIdentity(
    private val description: String,
    private val predicate: suspend (X509Certificate) -> Boolean,
) : ExpectedIdentity {
    override suspend fun matches(certificate: X509Certificate): Boolean = predicate(certificate)

    override fun toString(): String = description
}
