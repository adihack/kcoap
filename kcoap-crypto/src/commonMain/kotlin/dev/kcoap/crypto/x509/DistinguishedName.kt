package dev.kcoap.crypto.x509

/**
 * The issuer or subject of a certificate (RFC 5280 §4.1.2.4), checked for its structure and kept as encoded.
 *
 * Two names are the same when their encodings are. RFC 5280 §7.1 also lets names match that differ in case, in spaces
 * or in the type of their strings, but a certification authority has to write its name in the certificates it issues
 * exactly as in its own (§4.1.2.6), so the comparison by bytes refuses only chains that break this rule.
 */
internal class DistinguishedName private constructor(
    private val encoded: ByteArray,
    /** Each attribute's type, as [DerReader.readObjectIdentifier] has it, and its value. */
    private val attributes: List<Pair<String, DerReader.Element>>,
) {
    val isEmpty: Boolean get() = attributes.isEmpty()

    /** The commonName (OID 2.5.4.3) if there is exactly one, in a UTF8String, PrintableString or IA5String. */
    val commonName: String? = single(OID_COMMON_NAME)?.let(::text)

    /** The text of the one attribute of the type [oid], `2.5.4.3` for example; see [X509Certificate.subjectAttribute]. */
    fun attribute(oid: String): String? {
        val value = single(objectIdentifierOf(oid)) ?: return null
        return try {
            text(value)
        } catch (_: CertificateFormatException) {
            null
        }
    }

    private fun single(type: String): DerReader.Element? = attributes.filter { it.first == type }.singleOrNull()?.second

    override fun equals(other: Any?): Boolean = other is DistinguishedName && encoded.contentEquals(other.encoded)

    override fun hashCode(): Int = encoded.contentHashCode()

    companion object {
        /** `Name ::= SEQUENCE OF RelativeDistinguishedName`, each a non-empty SET OF AttributeTypeAndValue. */
        fun read(reader: DerReader): DistinguishedName {
            // A copy: the values are read when somebody asks for them, and the caller may use its array again by then.
            val name = reader.read(DerReader.SEQUENCE).encoded()
            val rdns = DerReader(name).read(DerReader.SEQUENCE).reader()
            val attributes = mutableListOf<Pair<String, DerReader.Element>>()
            while (!rdns.isAtEnd) {
                val rdn = rdns.read(DerReader.SET).reader()
                ensure(!rdn.isAtEnd) { "Empty relative distinguished name" }
                var previous: ByteArray? = null
                while (!rdn.isAtEnd) {
                    val attribute = rdn.read(DerReader.SEQUENCE)
                    val encoded = attribute.encoded()
                    ensure(previous == null || isAscending(previous, encoded)) { "Unsorted DER SET" }
                    previous = encoded
                    val fields = attribute.reader()
                    val type = fields.readObjectIdentifier()
                    val value = fields.read()
                    fields.expectEnd("an attribute of a name")
                    attributes += type to value
                }
            }
            return DistinguishedName(name, attributes)
        }

        /** Whether [first] sorts before [second], as DER orders the elements of a SET OF (X.690 §11.6). */
        private fun isAscending(first: ByteArray, second: ByteArray): Boolean {
            for (i in 0 until minOf(first.size, second.size)) {
                val difference = (first[i].toInt() and 0xFF) - (second[i].toInt() and 0xFF)
                if (difference != 0) return difference < 0
            }
            return first.size < second.size
        }

        /** The text of a string type whose bytes are UTF-8 as they are; null for the others. */
        private fun text(value: DerReader.Element): String? {
            if (value.tag !in TEXT_TAGS) return null
            val content = value.content()
            // Bytes beyond ASCII are no character of the other two, and each reader would make another one of them.
            ensure(value.tag == DerReader.UTF8_STRING || content.all { it >= 0 }) { "A name is not ASCII" }
            return try {
                content.decodeToString(throwOnInvalidSequence = true)
            } catch (e: CharacterCodingException) {
                throw CertificateFormatException("A name is not valid UTF-8", e)
            }
        }

        private const val OID_COMMON_NAME = "550403"
        private val TEXT_TAGS = setOf(DerReader.UTF8_STRING, DerReader.PRINTABLE_STRING, DerReader.IA5_STRING)
    }
}
