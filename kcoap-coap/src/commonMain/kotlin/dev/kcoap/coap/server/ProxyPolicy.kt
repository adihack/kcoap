package dev.kcoap.coap.server

import dev.kcoap.transport.Endpoint

/**
 * Which servers the clients of a [ForwardProxy] may reach through it. Everybody who reaches the proxy reaches what this
 * permits, with the proxy's address and from inside its network, so there is no default. [ProxyTargets] permits the
 * servers and networks it is given and is enough for most proxies.
 *
 * The proxy asks twice, and forwards a request only when both say yes. A client learns only 5.05 from a no, the same
 * one whatever the reason:
 * 1. [permitsTarget], with the host as the client wrote it, before the proxy looks a name up;
 * 2. [permitsAddress], with the address the request would go to. Who owns a name chooses its address, also one inside
 *    your network, and a different one each time (DNS rebinding). So a policy that permits names checks the address.
 *
 * It asks both again for each notification of an observation it forwards, and the observation ends when one says no.
 *
 * **An own policy** should permit what it knows and nothing else. Whatever it says, the proxy does not forward to
 * `0.0.0.0/8`, `::`, multicast and broadcast addresses, nor to `240.0.0.0/4`, to an address with an IPv6 zone, to one
 * of its own [ForwardProxy.addresses], or to an IPv6 address with one of these or a loopback or link-local IPv4 address
 * inside (IPv4-compatible, IPv4-translated, 6to4, Teredo, NAT64 with the prefix `64:ff9b::/96`), nor to any in
 * `64:ff9b:1::/48`, where it cannot tell (RFC 8215). Everything else is up to the policy, in particular loopback
 * (`127.0.0.0/8`, `::1`), where services listen that trust their own host, link-local addresses (`169.254.0.0/16`,
 * `fe80::/10`), private networks, the NAT64 prefix of your own network, behind which is all of IPv4, and the other
 * addresses of the proxy's own host, which the proxy does not know.
 *
 * To tell clients apart, ask a [ProxyTargets] after a rule of your own:
 *
 * ```
 * class ForOperators(private val targets: ProxyTargets) : ProxyPolicy {
 *     override suspend fun permitsTarget(request: ProxyRequest) =
 *         request.peerIdentity in operators && targets.permitsTarget(request)
 *     override suspend fun permitsAddress(request: ProxyRequest, address: Endpoint.Udp) =
 *         targets.permitsAddress(request, address)
 * }
 * ```
 *
 * It runs in many coroutines at once, so it must be thread safe, and it should be quick, since a request waits for
 * it. One that throws permits nothing: the client gets 5.00, as from a failing handler.
 */
public interface ProxyPolicy {
    /** Whether [request] may be forwarded as far as its target says. */
    public suspend fun permitsTarget(request: ProxyRequest): Boolean

    /** Whether [request] may go to [address], which its target's host led to. */
    public suspend fun permitsAddress(request: ProxyRequest, address: Endpoint.Udp): Boolean
}
