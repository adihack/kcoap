package dev.kcoap.crypto.x509

import dev.kcoap.common.toHex

/** One name in the subjectAltName extension of a certificate, for which its issuer vouches (RFC 5280 §4.2.1.6). */
public sealed class SubjectAlternativeName {
    /** A dNSName, as the certificate spells it: visible ASCII, in upper or lower case. */
    public class DnsName internal constructor(public val name: String) : SubjectAlternativeName() {
        override fun toString(): String = "DNS:$name"
    }

    /** A uniformResourceIdentifier, as the certificate spells it: an absolute URI in visible ASCII. */
    public class Uri internal constructor(public val uri: String) : SubjectAlternativeName() {
        override fun toString(): String = "URI:$uri"
    }

    /** An iPAddress: 4 bytes for IPv4 and 16 for IPv6. */
    public class IpAddress internal constructor(address: ByteArray) : SubjectAlternativeName() {
        private val bytes = address.copyOf()

        /** The address in network byte order. */
        public val address: ByteArray get() = bytes.copyOf()

        override fun toString(): String = "IP:${bytes.toHex()}"
    }

    /**
     * A name of another kind, which kcoap checks for its form and does not compare: [number] is its choice in
     * GeneralName (0 otherName, 1 rfc822Name, 4 directoryName, ...), and [value] the DER content of that choice.
     */
    public class Other internal constructor(public val number: Int, value: ByteArray) : SubjectAlternativeName() {
        private val bytes = value.copyOf()

        public val value: ByteArray get() = bytes.copyOf()

        override fun toString(): String = "Other($number, ${bytes.size} bytes)"
    }

    internal companion object {
        /** `GeneralNames ::= SEQUENCE SIZE (1..MAX) OF GeneralName`. */
        fun readAll(reader: DerReader): List<SubjectAlternativeName> {
            val names = reader.read(DerReader.SEQUENCE).reader()
            ensure(!names.isAtEnd) { "Empty subjectAltName" }
            return buildList { while (!names.isAtEnd) add(read(names.read())) }
        }

        private fun read(name: DerReader.Element): SubjectAlternativeName {
            val number = name.tag and 0x1F
            // otherName, x400Address, directoryName and ediPartyName are constructed, the strings are not.
            val expectedTag =
                if (number in CONSTRUCTED) DerReader.contextConstructed(number) else DerReader.contextPrimitive(number)
            ensure(number <= REGISTERED_ID && name.tag == expectedTag) { "Unknown kind of subjectAltName ${name.tag}" }
            val content = name.content()
            return when (number) {
                DNS_NAME -> DnsName(visibleAscii(content))
                URI -> {
                    val uri = visibleAscii(content)
                    ensure(isAbsolute(uri)) { "A subjectAltName with a relative URI" }
                    Uri(uri)
                }
                IP_ADDRESS -> {
                    ensure(content.size == 4 || content.size == 16) { "An iPAddress of ${content.size} bytes" }
                    IpAddress(content)
                }
                else -> {
                    checkForm(number, name)
                    Other(number, content)
                }
            }
        }

        /** Fails when [name] is not what its [number] says, as far as that shows without its schema. */
        private fun checkForm(number: Int, name: DerReader.Element) {
            when (number) {
                RFC822_NAME -> visibleAscii(name.content())
                REGISTERED_ID -> DerReader.checkObjectIdentifier(name.content())
                DIRECTORY_NAME -> name.reader().let { field ->
                    DistinguishedName.read(field)
                    field.expectEnd("a directoryName")
                }
                else -> name.reader().let { fields ->
                    ensure(!fields.isAtEnd) { "Empty subjectAltName" }
                    while (!fields.isAtEnd) fields.read()
                }
            }
        }

        /** Whether [uri] starts with a scheme (RFC 3986 §3.1), which RFC 5280 §4.2.1.6 requires. */
        private fun isAbsolute(uri: String): Boolean {
            val scheme = uri.substringBefore(':', missingDelimiterValue = "")
            return scheme.isNotEmpty() && scheme[0].isAsciiLetter() &&
                scheme.all { it.isAsciiLetter() || it in '0'..'9' || it in "+-." }
        }

        private fun Char.isAsciiLetter(): Boolean = this in 'a'..'z' || this in 'A'..'Z'

        /**
         * An IA5String without control characters and spaces, which neither a DNS name nor a URI has. A NUL in one is
         * an attack on implementations that end a name there.
         */
        private fun visibleAscii(content: ByteArray): String {
            ensure(content.isNotEmpty() && content.all { it in 0x21..0x7E }) { "A subjectAltName that is no name" }
            return content.decodeToString()
        }

        private const val RFC822_NAME = 1
        private const val DNS_NAME = 2
        private const val DIRECTORY_NAME = 4
        private const val URI = 6
        private const val IP_ADDRESS = 7
        private const val REGISTERED_ID = 8
        private val CONSTRUCTED = setOf(0, 3, 4, 5)
    }
}
