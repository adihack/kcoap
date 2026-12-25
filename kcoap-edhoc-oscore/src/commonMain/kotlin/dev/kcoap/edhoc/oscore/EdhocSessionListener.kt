package dev.kcoap.edhoc.oscore

import dev.kcoap.edhoc.EdhocSession
import dev.kcoap.oscore.SecurityContext

/**
 * Called by an [EdhocServer] when an EDHOC session completes and its OSCORE context is in the server's
 * repository (RFC 9528 Appendix A.1). Pending sessions it refused or dropped go to [EdhocServerEventListener].
 */
public fun interface EdhocSessionListener {
    /**
     * [session] completed, and [context], derived from it, now verifies its peer's requests.
     *
     * [session] holds PRK_out and PRK_exporter until this returns: take what you need from its exporter here. Then the
     * server [destroys][EdhocSession.destroy] it, since the context's keys could be derived from them again (RFC 9528
     * §9.8); its credentials, identifiers and cipher suite stay readable, and the context has its own keys. With
     * [EdhocServer]'s `keepsSessionKeys` the listener owns the session instead and destroys it later.
     */
    public suspend fun onEstablished(session: EdhocSession, context: SecurityContext)
}
