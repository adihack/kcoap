package dev.kcoap.coap.server

import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.OptionSet
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.IpLiteral

/**
 * Whom a request to a [ForwardProxy] with [addresses] is for. Works on options that may be anything, none of which is an
 * exception.
 */
internal class ProxyAddresses(private val addresses: List<CoapUri>) {
    sealed interface Target {
        /** The URI, with its host in the one form in which equal ones are equal (RFC 7252 §6.6). */
        class Known(val uri: CoapUri) : Target

        /** The request names no server that this proxy could know. */
        data object Unknown : Target

        /** The request leaves out what the proxy cannot fill in. */
        data object Ambiguous : Target
    }

    /** The addresses as IP addresses, which no name leads to. */
    private val endpoints: Set<Endpoint> = addresses
        .filter { it.scheme == CoapScheme.COAP && IpLiteral.canonical(it.host) != null }
        .map { Endpoint.Udp(it.host, it.port) }.toSet()

    /** Whether [target], a [Target.Known] one, is this proxy. */
    fun isOwn(target: CoapUri): Boolean =
        addresses.any { it.scheme == target.scheme && it.port == target.port && hostOf(it) == target.host }

    /** Whether a request to [address] would come back to this proxy. */
    fun isOwn(address: Endpoint): Boolean = address in endpoints

    /**
     * What a request with [options] from [client] asks for: its Proxy-Uri, which takes precedence over Uri-Host,
     * Uri-Port, Uri-Path and Uri-Query (RFC 7252 §5.10.2 MUST), or the URI that its options make with Proxy-Scheme as the
     * scheme. What those leave out is the address that the client sent the request to (§6.5). Neither the transports nor
     * a NAT say which that was, so every address counts that it may have been, and where these make several servers of
     * the request the proxy does not guess. But a request that is for the proxy at any of them is for the proxy.
     */
    fun targetOf(options: OptionSet, client: Endpoint): Target {
        options.proxyUri?.let { return known(CoapUri.parseOrNull(it)) }
        val scheme = options.proxyScheme?.let { CoapScheme.fromScheme(it.lowercase()) } ?: return Target.Unknown
        val sentTo = if (options.uriHost == null) destinationsOf(client) else reachedBy(client)
        val authorities = if (sentTo.isEmpty() && options.uriHost != null) {
            listOf("" to scheme.defaultPort)
        } else {
            sentTo.map { hostOf(it) to it.port }
        }
        val targets = authorities.map { (host, port) -> known(CoapUri.fromOptionsOrNull(scheme, host, port, options)) }
        val known = targets.filterIsInstance<Target.Known>()
        return when {
            targets.isEmpty() -> Target.Ambiguous
            known.size < targets.size -> Target.Unknown
            known.distinctBy { it.uri }.size == 1 || known.all { isOwn(it.uri) } -> known.first()
            else -> Target.Ambiguous
        }
    }

    /**
     * The addresses that a client at [client] may use: those with the scheme it came over. One that came without TLS,
     * where there is only an address with it, had it end in front of this proxy.
     */
    private fun reachedBy(client: Endpoint): List<CoapUri> {
        val scheme = when (client) {
            is Endpoint.Tcp -> client.scheme
            is Endpoint.WebSocket -> client.scheme
            is Endpoint.Secure -> CoapScheme.COAPS
            is Endpoint.Udp, is Endpoint.Opaque -> CoapScheme.COAP
        }
        return addresses.filter { it.scheme == scheme }.ifEmpty { addresses.filter { it.scheme.kind == scheme.kind } }
    }

    /**
     * Those of [reachedBy] that a request without Uri-Host was for. The host is then the IP address it was sent to, which
     * is of the same family as the one it came from (RFC 7252 §6.5), or over a WebSocket the name in the Host header and
     * with TLS the one in the handshake (RFC 8323 §8.5).
     */
    private fun destinationsOf(client: Endpoint): List<CoapUri> {
        val reached = reachedBy(client)
        val (names, literals) = reached.partition { IpLiteral.parse(it.host) == null }
        val from = when (client) {
            is Endpoint.Udp -> client.host
            is Endpoint.Tcp -> client.host
            is Endpoint.Secure -> (client.via as? Endpoint.Udp)?.host
            is Endpoint.WebSocket, is Endpoint.Opaque -> null
        }
        val family = from?.let { IpLiteral.parse(it) }?.size
        val near = literals.filter { family == null || IpLiteral.parse(it.host)?.size == family }
        val mayBeNamed = client is Endpoint.WebSocket || (client is Endpoint.Tcp && client.usesTls)
        return (if (mayBeNamed) near + names else near).ifEmpty { names }.ifEmpty { reached }
    }

    /** [uri] with its host as [hostOf] has it, which may be longer than a host can be. */
    private fun known(uri: CoapUri?): Target {
        if (uri == null) return Target.Unknown
        val rest = uri.toOptions().filter { it.number in PATH_AND_QUERY }
        val found = CoapUri.fromOptionsOrNull(uri.scheme, hostOf(uri), uri.port, OptionSet.of(rest))
        return if (found == null) Target.Unknown else Target.Known(found)
    }

    private fun hostOf(uri: CoapUri): String = IpLiteral.canonical(uri.host) ?: uri.host.lowercase()

    private companion object {
        val PATH_AND_QUERY = setOf(CoapOptions.URI_PATH.number, CoapOptions.URI_QUERY.number)
    }
}

/**
 * The scheme, host and port of this target for a log or an event. Percent-encoded, as a client chose the host, which
 * may have line breaks in it that would make lines of their own in a log.
 */
internal val CoapUri.authorityText: String
    get() {
        val text = CoapUri(scheme, host, port).toString().removeSuffix("/")
        return if (port == scheme.defaultPort) "$text:$port" else text
    }
