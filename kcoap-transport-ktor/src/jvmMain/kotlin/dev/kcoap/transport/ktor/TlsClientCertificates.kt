package dev.kcoap.transport.ktor

/**
 * Whether a [KtorTlsListener] asks clients for a certificate, and which it trusts. The certificate of a client is its
 * [dev.kcoap.transport.PeerIdentity], which access policies and handlers see; there is no name in it that TLS checks,
 * so which client may do what is for them to decide.
 */
public sealed interface TlsClientCertificates {
    /** Clients are not asked for a certificate, and have no identity. */
    public data object NotRequested : TlsClientCertificates

    /**
     * A client may show a certificate, which must be valid under [trust]. One that shows none is served too, without an
     * identity; one whose certificate is refused is not.
     */
    public class Optional(public val trust: TlsTrust) : TlsClientCertificates {
        override fun toString(): String = "Optional(trust=$trust)"
    }

    /**
     * Only clients with a certificate that is valid under [trust] are served. That should be the authority that issues
     * the clients' certificates: [TlsTrust.Platform] admits anybody who has a certificate of a public one.
     */
    public class Required(public val trust: TlsTrust) : TlsClientCertificates {
        override fun toString(): String = "Required(trust=$trust)"
    }
}

/** Whose certificates count, or null when nobody is asked for one. */
internal val TlsClientCertificates.trustOrNull: TlsTrust?
    get() = when (this) {
        TlsClientCertificates.NotRequested -> null
        is TlsClientCertificates.Optional -> trust
        is TlsClientCertificates.Required -> trust
    }
