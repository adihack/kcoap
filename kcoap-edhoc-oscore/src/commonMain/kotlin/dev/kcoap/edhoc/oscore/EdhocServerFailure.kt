package dev.kcoap.edhoc.oscore

import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocException

/**
 * An EDHOC session failed on the server's side: the context repository, the sequence number store or the session
 * listener threw after message_3 verified, or something the application gave to EDHOC, such as a credential resolver,
 * was cancelled on its own. The peer is told only [DIAGNOSTIC], in a 5.00 response, as
 * RFC 9528 Appendix A.2.3 recommends for server errors; [detail] and [cause] say why, for this side's logs.
 */
internal class EdhocServerFailure(detail: String, cause: Throwable) :
    EdhocException(EdhocError.unspecified(DIAGNOSTIC), detail, cause) {
    companion object {
        const val DIAGNOSTIC = "EDHOC failed"
    }
}
