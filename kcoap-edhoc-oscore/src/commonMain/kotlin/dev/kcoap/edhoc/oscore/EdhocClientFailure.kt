package dev.kcoap.edhoc.oscore

import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocException

/**
 * An EDHOC session failed on the client's side: after message_2 verified, its OSCORE context could not be derived
 * (RFC 9528 Appendix A.1), because the sequence number store or the crypto backend threw, or not be added to the
 * client's contexts ([ClientContexts], [IDENTIFIER_IN_USE] when another one has its Recipient ID); or something the
 * application gave to EDHOC, such as a credential resolver, was cancelled on its own ([CANCELLED]). [detail] and
 * [cause] say why, for this side's logs. The error is error code 1 (RFC 9528 §6.2). It goes to the server when
 * message_2 is still without an answer ([isReply]), as in [EdhocClientHandshake.runCombined]; after message_3 the
 * server has completed its session, and [errorMessage] is null.
 *
 * It mirrors [EdhocServerFailure], so that [EdhocClientHandshake.run] and [EdhocClientHandshake.runCombined] fail
 * only with an [EdhocException] or another [dev.kcoap.common.KcoapException], which their `@Throws` lists.
 */
internal class EdhocClientFailure(
    detail: String,
    cause: Throwable?,
    private val isReply: Boolean,
    diagnostic: String = DIAGNOSTIC,
) : EdhocException(EdhocError.unspecified(diagnostic), detail, cause) {
    override val errorMessage: ByteArray? get() = if (isReply) error.encode() else null

    companion object {
        const val DIAGNOSTIC = "OSCORE context not derived"
        const val CANCELLED = "EDHOC failed"

        /** As `EdhocServer` says it. */
        const val IDENTIFIER_IN_USE = "Connection identifier in use"
    }
}
