package dev.kcoap.coap.server

import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.LinkFormat
import dev.kcoap.coap.WebLink
import dev.kcoap.transport.CoapScheme

/**
 * `/.well-known/core` (RFC 6690 §4): links to the discoverable resources of [owner]'s tree that the caller may
 * use, in link format, filtered by the query as RFC 6690 §4.1 describes. Large documents go block-wise like any
 * response.
 *
 * It is [AccessPolicy.Public] whatever the server's default, so clients find the EDHOC resource and anything
 * else offered in the clear. It lists a resource only when the resource's policy permits a GET by the caller
 * (RFC 6690 §4: which links to include is up to the server), so a caller without message security does not see
 * the protected ones (ADR 0008). The resources only OSCORE reaches ([AccessPolicy.MessageSecurityRequired]) carry
 * the `osc` attribute (RFC 8613 §9). For the same reason it asks for no fresh requests, whatever the root does.
 *
 * A link target is a URI reference (RFC 6690 §2), so names are percent-encoded in it: a resource called `living room`
 * is `</living%20room>`. A resource with a name that no Uri-Path can hold, such as `..`, is not listed.
 */
internal class WellKnownCore(private val owner: CoapServer) : CoapResource(NAME) {
    override val isDiscoverable: Boolean get() = false

    override val access: AccessPolicy get() = AccessPolicy.Public

    override val freshness: RequestFreshness get() = RequestFreshness.NotRequired

    override suspend fun handleGet(context: RequestContext): CoapResponse {
        val links = links(context)
        return CoapResponse.content(LinkFormat.serialize(links).encodeToByteArray(), ContentFormat.LINK_FORMAT)
    }

    /**
     * Depth first, in the order resources were added: those the caller of [context] may use and its query asks for.
     * Each resource is governed by its own policy, else the one it inherits on the way down, else the server's
     * default; a policy that throws leaves its link out and no other.
     */
    private suspend fun links(context: RequestContext): List<WebLink> {
        val links = mutableListOf<WebLink>()
        suspend fun visit(resource: CoapResource, inherited: AccessPolicy?) {
            val governing = resource.access ?: inherited
            if (resource.isDiscoverable) {
                val policy = governing ?: owner.config.defaultAccess
                if (owner.permitsDiscovery(policy, resource, context)) {
                    link(resource, policy)?.let { if (matches(it, resource.path, context.query)) links += it }
                }
            }
            resource.children.forEach { visit(it, governing) }
        }
        visit(owner.root, null)
        return links
    }

    /**
     * The filter of RFC 6690 §4.1. A client may ask for the `href` it read in a link, or write it into a URI, whose
     * query arrives decoded, so the target matches as [link] has it and with the names as they are, [path].
     */
    private fun matches(link: WebLink, path: String, query: List<String>): Boolean =
        setOf(link.target, path).any { LinkFormat.filter(listOf(WebLink(it, link.attributes)), query).isNotEmpty() }

    /** The link to [resource], or null when no URI leads to it. */
    private fun link(resource: CoapResource, policy: AccessPolicy): WebLink? {
        val target = try {
            // Only the path is used; the host is there because a URI has one.
            CoapUri(CoapScheme.COAP, "localhost", pathSegments = resource.segments).path
        } catch (_: IllegalArgumentException) {
            return null
        }
        val link = resource.attributes.toLink(target, resource.isObservable)
        if (policy != AccessPolicy.MessageSecurityRequired || link.has(LinkFormat.OSCORE)) return link
        return WebLink(link.target, link.attributes + (LinkFormat.OSCORE to null))
    }

    companion object {
        const val CONTAINER: String = ".well-known"
        const val NAME: String = "core"
    }
}
