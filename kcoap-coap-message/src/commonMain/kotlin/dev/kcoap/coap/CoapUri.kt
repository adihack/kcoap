package dev.kcoap.coap

import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.IpLiteral

/**
 * A CoAP URI (RFC 7252 §6, RFC 8323 §8) and its mapping to request options.
 *
 * [parse] follows the decomposition algorithm of RFC 7252 §6.4 and [toString] the composition of §6.5,
 * so `CoapUri.parse(s).toString()` normalizes `s`. [parse] is for URIs the application supplies and throws on a
 * malformed one; a URI a peer supplied goes through [parseOrNull], which never throws. A relative reference, such as a
 * link target of `/.well-known/core`, becomes a URI with [resolve] or [resolveOrNull].
 *
 * Every part fits its option, so a `CoapUri` can always be sent: the constructor throws [IllegalArgumentException]
 * for a host that is not 1 to 255 bytes of UTF-8, a segment longer than 255 bytes, and the path segments "." and "..",
 * which RFC 7252 §5.10.1 forbids in Uri-Path.
 *
 * @property host the host without brackets; IPv6 literals are bracketed again by [toString].
 */
public class CoapUri(
    public val scheme: CoapScheme,
    public val host: String,
    public val port: Int = scheme.defaultPort,
    pathSegments: List<String> = emptyList(),
    querySegments: List<String> = emptyList(),
) {
    /** Decoded Uri-Path values; an empty list is the root path. A copy of the list given. */
    public val pathSegments: List<String> = pathSegments.toList()

    /** Decoded Uri-Query values. A copy of the list given. */
    public val querySegments: List<String> = querySegments.toList()

    init {
        // MalformedUri, not require: parseOrNull and fromOptionsOrNull turn exactly this exception into null.
        if (host.isEmpty()) throw MalformedUri("A CoAP URI needs a host")
        if (port !in 1..65535) throw MalformedUri("Port out of range: $port")
        checkFitsOption("host", host)
        this.pathSegments.forEach {
            checkFitsOption("path segment", it)
            if (isDotSegment(it)) throw MalformedUri("A path segment must not be \"$it\" (RFC 7252 §5.10.1)")
        }
        this.querySegments.forEach { checkFitsOption("query segment", it) }
    }

    /**
     * True for IPv4 and IPv6 literals, which RFC 7252 §6.4 step 5 sends without a Uri-Host option. A host that only
     * looks like an address, such as `999.1.1.1`, is a name (RFC 3986 §3.2.2).
     */
    public val isIpLiteral: Boolean get() = ':' in host || IpLiteral.parse(host) != null

    /** "/a/b", or "/" for the root. */
    public val path: String get() = pathSegments.joinToString("/", prefix = "/") { percentEncode(it, PATH_SAFE) }

    /**
     * The request options this URI turns into (RFC 7252 §6.4 steps 5–8). Uri-Port is included only when
     * [destinationPort] differs from [port], which happens when sending to a proxy. An IP literal as the host is taken
     * to be the destination; when the request may go to another address, use the overload with a destination host.
     */
    public fun toOptions(destinationPort: Int = port): OptionSet = toOptions(host, destinationPort)

    /**
     * The request options this URI turns into for a request sent to [destinationHost], an IP address, and
     * [destinationPort], for a resolver that maps the URI's authority to another endpoint, such as a gateway. Uri-Host
     * is left out only when the URI names that very address (RFC 7252 §6.4 step 5), and Uri-Port only when it names
     * that port (step 7), so the server always sees the authority of this URI.
     */
    public fun toOptions(destinationHost: String, destinationPort: Int): OptionSet = OptionSet.build {
        if (!isIpLiteral) {
            uriHost(host)
        } else if (addressOf(host) != addressOf(destinationHost)) {
            uriHost(if (':' in host) "[${withoutZone(host)}]" else host)
        }
        if (port != destinationPort) uriPort(port)
        uriPathSegments(pathSegments)
        querySegments.forEach { uriQuery(it) }
    }

    /**
     * The URI that [reference] stands for with this one as its base (RFC 3986 §5.2): an absolute URI, or a reference
     * without a scheme, such as `../sensors?rt=temp`. For references the application supplies; one from a peer, such as
     * the target of a link, goes through [resolveOrNull].
     *
     * @throws IllegalArgumentException where [parse] would throw for the resolved URI: another scheme than CoAP's, a
     *   scheme without an authority as in `coap:a`, a fragment (RFC 7252 §6.4 step 4), a malformed percent-encoding.
     */
    @Throws(IllegalArgumentException::class)
    public fun resolve(reference: String): CoapUri {
        val (schemeText, authority, pathText, query, fragment) =
            REFERENCE.matchEntire(reference)?.destructured ?: throw MalformedUri("Not a URI reference: $reference")
        if (schemeText.isNotEmpty()) return decompose(reference)
        if (authority.isNotEmpty()) return decompose("${scheme.scheme}:$reference")
        if (fragment.isNotEmpty()) throw MalformedUri("CoAP URIs must not have a fragment: $reference")
        val newQuery = if (query.isEmpty()) null else queryOf(query.drop(1))
        val newPath = when {
            pathText.isEmpty() -> return CoapUri(scheme, host, port, pathSegments, newQuery ?: querySegments)
            pathText.startsWith("/") -> pathText
            // RFC 3986 §5.2.3: the reference replaces what follows the last slash of the base's path.
            else -> path.substringBeforeLast('/') + "/" + pathText
        }
        return CoapUri(scheme, host, port, pathOf(newPath), newQuery ?: emptyList())
    }

    /**
     * Resolves [reference] like [resolve], or returns null where [resolve] throws: for references a peer supplied, such
     * as the targets of the links in its `/.well-known/core`, whose malformation is the peer's.
     */
    public fun resolveOrNull(reference: String): CoapUri? = try {
        resolve(reference)
    } catch (_: MalformedUri) {
        null
    }

    override fun toString(): String = buildString {
        append(scheme.scheme).append("://")
        // A host with a colon that is no address, which a peer can put into Uri-Host, is a name like any other (§6.5).
        if (IpLiteral.parse(withoutZone(host)) != null && ':' in host) {
            append('[').append(withoutZone(host))
            if ('%' in host) append('%').append(percentEncode(host.substringAfter('%'), UNRESERVED))
            append(']')
        } else {
            append(percentEncode(host, HOST_SAFE))
        }
        if (port != scheme.defaultPort) append(':').append(port)
        append(path)
        if (querySegments.isNotEmpty()) {
            append('?').append(querySegments.joinToString("&") { percentEncode(it, QUERY_SAFE) })
        }
    }

    override fun equals(other: Any?): Boolean = other is CoapUri && toString() == other.toString()

    override fun hashCode(): Int = toString().hashCode()

    public companion object {
        // Brackets are escaped even where Java's syntax would not need it: JavaScript compiles regexes in
        // Unicode mode, which rejects a lone "]". After an authority a path is empty or starts with a slash (RFC 3986
        // §3.3), or "h:80x" would be the port 80 and the path "x".
        private val URI = Regex("""^([A-Za-z][A-Za-z0-9+.-]*)://(\[[^\]]*\]|[^/:?#\[]*)(?::(\d*))?((?:/[^?#]*)?)(?:\?([^#]*))?(#.*)?$""")

        // RFC 3986 appendix B, with the delimiters inside the groups: an empty group is an absent component.
        private val REFERENCE = Regex("""^([^:/?#]+:)?(//[^/?#]*)?([^?#]*)(\?[^#]*)?(#[\s\S]*)?$""")

        // RFC 3986 §3.2.1: what precedes an "@" in the authority, often a name and a password.
        private val USER_INFORMATION = Regex("""^[^/?#]*//[^/?#]*@""")

        /** The longest Uri-Host, Uri-Path and Uri-Query, in bytes (RFC 7252 §5.10, table 4). */
        private const val MAX_OPTION_LENGTH = 255

        private const val UNRESERVED = "-._~"
        private const val SUB_DELIMS = "!$&'()*+,;="
        private const val PATH_SAFE = "$UNRESERVED$SUB_DELIMS:@"
        private const val HOST_SAFE = "$UNRESERVED$SUB_DELIMS"

        // "&" separates query segments, so it must be escaped inside one.
        private val QUERY_SAFE = "$UNRESERVED$SUB_DELIMS:@/?".replace("&", "")

        /**
         * Parses an absolute `coap`, `coaps`, `coap+tcp`, `coaps+tcp`, `coap+ws` or `coaps+ws` URI, one the
         * application supplies; a URI from a peer goes through [parseOrNull].
         *
         * The exception is listed in `@Throws`, since the application's URIs are often typed in: on Apple
         * platforms Swift catches a malformed one as an `NSError` (`try CoapUri.Companion.shared.parse(text:)`),
         * with the Kotlin exception in its `userInfo` under `"KotlinException"`.
         *
         * Dot segments are resolved first (RFC 3986 §5.2.4, RFC 7252 §6.4 step 2), so `/a/../b` is `/b`.
         *
         * @throws IllegalArgumentException for relative URIs, other schemes, fragments (RFC 7252 §6.4
         *   step 4), user information, which §6.1 has no place for, missing hosts, ports that are no number in
         *   1..65535, malformed percent-encodings, ones that are not UTF-8 or hide a dot segment as `%2E%2E`, and parts
         *   longer than the 255 bytes of their option.
         */
        @Throws(IllegalArgumentException::class)
        public fun parse(text: String): CoapUri = decompose(text)

        /**
         * Parses [text] like [parse], or returns null where [parse] throws. For URIs a peer supplied, such as link
         * targets in a link-format document (RFC 6690 §2) or a URI built from Location-Path and Location-Query
         * (RFC 7252 §5.10.7), whose malformation is the peer's, not the application's.
         */
        public fun parseOrNull(text: String): CoapUri? = try {
            decompose(text)
        } catch (_: MalformedUri) {
            null
        }

        /** RFC 7252 §6.4 steps 1–8; throws only [MalformedUri]. */
        private fun decompose(text: String): CoapUri {
            // First, because the other messages quote the text, and exceptions end up in logs (RFC 3986 §7.5).
            if (USER_INFORMATION.containsMatchIn(text)) throw MalformedUri("CoAP URIs must not have user information")
            val match = URI.matchEntire(text) ?: throw MalformedUri("Not an absolute URI: $text")
            val (schemeText, hostText, portText, pathText, queryText, fragment) = match.destructured
            val scheme = CoapScheme.fromScheme(schemeText) ?: throw MalformedUri("Not a CoAP scheme: $schemeText")
            if (fragment.isNotEmpty()) throw MalformedUri("CoAP URIs must not have a fragment: $text")

            val host = if (hostText.startsWith("[")) {
                hostText.removeSurrounding("[", "]").lowercase()
            } else {
                percentDecode(hostText).lowercase()
            }
            val port = if (portText.isEmpty()) scheme.defaultPort else portText.toIntOrNull() ?: -1
            if (port !in 1..65535) throw MalformedUri("Port out of range: $portText")

            val query = if (match.groups[5] == null) emptyList() else queryOf(queryText)
            return CoapUri(scheme, host, port, pathOf(pathText), query)
        }

        /** The Uri-Path values of [text], which is empty or starts with a slash. */
        private fun pathOf(text: String): List<String> {
            val segments = withoutDotSegments(text.removePrefix("/").split('/'))
            // RFC 7252 §6.4 step 8: an empty path or "/" gives no Uri-Path options.
            return if (segments == listOf("")) emptyList() else segments.map(::percentDecode)
        }

        private fun queryOf(text: String): List<String> = text.split('&').map(::percentDecode)

        /**
         * RFC 3986 §5.2.4 on the segments that follow the slashes of a path. It runs before decoding, where a dot is
         * still told from an encoded one. A path that ends in a dot segment ends in a slash afterwards.
         */
        private fun withoutDotSegments(segments: List<String>): List<String> {
            val kept = mutableListOf<String>()
            for ((index, segment) in segments.withIndex()) {
                if (segment == "..") kept.removeLastOrNull()
                if (!isDotSegment(segment)) kept += segment else if (index == segments.lastIndex) kept += ""
            }
            return kept
        }

        /** @throws MalformedUri when [text] is no option value of up to 255 bytes, or no Unicode text at all. */
        private fun checkFitsOption(what: String, text: String) {
            val length = utf8(text).size
            if (length > MAX_OPTION_LENGTH) throw MalformedUri("A $what of $length bytes; at most $MAX_OPTION_LENGTH fit its option")
        }

        /** The address [host] writes, in its one canonical text. */
        private fun addressOf(host: String): String = withoutZone(host).let { IpLiteral.canonical(it) ?: it }

        /** An IPv6 zone means something on this node only, so no peer is told it (RFC 6874 §1). */
        private fun withoutZone(host: String): String = host.substringBefore('%')

        /**
         * Rebuilds a URI from request options (RFC 7252 §6.5), as a server or proxy sees it: Uri-Host and Uri-Port
         * where present, else [destinationHost] and [destinationPort]. For options the application built; the
         * options of a received request are a peer's input and go through [fromOptionsOrNull].
         *
         * @throws IllegalArgumentException when the host is empty or the port is outside 1..65535, such as an
         *   empty Uri-Port option, which is the value 0 (RFC 7252 §3.2), or when a Uri-Path is "." or ".." (§5.10.1).
         */
        public fun fromOptions(scheme: CoapScheme, destinationHost: String, destinationPort: Int, options: OptionSet): CoapUri =
            CoapUri(
                scheme = scheme,
                // An IPv6 address in Uri-Host is an IP-literal, brackets included (§6.5 step 2).
                host = options.uriHost?.removeSurrounding("[", "]") ?: destinationHost,
                port = options.uriPort ?: destinationPort,
                pathSegments = options.uriPath,
                querySegments = options.uriQuery,
            )

        /**
         * Rebuilds a URI like [fromOptions], or returns null where [fromOptions] throws: for the options of a
         * received request, whose Uri-Port of 0 (a valid option, RFC 7252 §5.10.1) or other bad value is the
         * peer's, not the application's. A Uri-* option whose length is outside its range (§5.4.3) or that is no
         * UTF-8 (§3.2) gives null too, and so does a Uri-Path of "..", which must not reach whatever the path is
         * mapped to (§5.10.1, §11.1).
         */
        public fun fromOptionsOrNull(scheme: CoapScheme, destinationHost: String, destinationPort: Int, options: OptionSet): CoapUri? {
            if (options.any { it.number in URI_OPTIONS && !it.isWellFormed }) return null
            return try {
                fromOptions(scheme, destinationHost, destinationPort, options)
            } catch (_: MalformedUri) {
                null
            }
        }

        /** The options a request's URI is made of (RFC 7252 §6.5). */
        private val URI_OPTIONS =
            with(CoapOptions) { listOf(URI_HOST, URI_PORT, URI_PATH, URI_QUERY) }.map { it.number }.toSet()

        /**
         * RFC 7252 §6.4 steps 5, 8 and 9: the percent-encoded bytes and the text between them are UTF-8 together. Two
         * encodings that are no UTF-8 are refused, not replaced, or both would name the same resource.
         */
        private fun percentDecode(text: String): String {
            val encoded = utf8(text)
            val decoded = ByteArray(encoded.size)
            var length = 0
            var i = 0
            // On bytes, since no part of a longer UTF-8 sequence is the byte of '%'.
            while (i < encoded.size) {
                if (encoded[i] != '%'.code.toByte()) {
                    decoded[length++] = encoded[i++]
                    continue
                }
                if (i + 3 > encoded.size) throw MalformedUri("Truncated percent-encoding in $text")
                val hex = encoded.decodeToString(i + 1, i + 3)
                // Two hex digits only: toIntOrNull alone would take a sign, as in "%+F".
                if (!hex.all(::isHexDigit)) throw MalformedUri("Invalid percent-encoding %$hex")
                decoded[length++] = hex.toInt(16).toByte()
                i += 3
            }
            return try {
                decoded.decodeToString(0, length, throwOnInvalidSequence = true)
            } catch (_: CharacterCodingException) {
                throw MalformedUri("Percent-encoding that is not UTF-8 in $text")
            }
        }

        /** [text] in UTF-8, which half of a surrogate pair has no encoding in. */
        private fun utf8(text: String): ByteArray = try {
            text.encodeToByteArray(throwOnInvalidSequence = true)
        } catch (_: CharacterCodingException) {
            throw MalformedUri("Text with an unpaired surrogate in a URI")
        }

        private fun isHexDigit(c: Char): Boolean = c in '0'..'9' || c in 'a'..'f' || c in 'A'..'F'

        private fun percentEncode(text: String, safe: String): String = buildString {
            for (byte in text.encodeToByteArray()) {
                val c = (byte.toInt() and 0xFF).toChar()
                if (c.isLetterOrDigit() && c.code < 128 || c in safe) {
                    append(c)
                } else {
                    append('%').append((byte.toInt() and 0xFF).toString(16).uppercase().padStart(2, '0'))
                }
            }
        }
    }
}

/** RFC 3986 §3.3: a step in a path, not a name, which RFC 7252 §5.10.1 and §5.10.7 keep out of options. */
internal fun isDotSegment(segment: String): Boolean = segment == "." || segment == ".."

/** What [CoapUri] throws for a malformed URI, and the only failure its `OrNull` functions turn into null. */
private class MalformedUri(message: String) : IllegalArgumentException(message)
