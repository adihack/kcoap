package dev.kcoap.edhoc.oscore

import dev.kcoap.edhoc.EdhocSession
import dev.kcoap.oscore.SecurityContext

/**
 * An established EDHOC session and the OSCORE context derived from it (RFC 9528 Appendix A.1), as
 * [EdhocClientHandshake] returns them.
 *
 * @property edhoc the session, for its peer credential, exporter and key update. It holds PRK_out and PRK_exporter,
 *   enough to derive the keys of [oscore] again: call [EdhocSession.destroy] once no further key is to come from it
 *   (RFC 9528 §9.8). [oscore] has its own keys and keeps working.
 * @property oscore the client's OSCORE context; its Sender ID is the server's C_R.
 */
public class EdhocOscoreSession(public val edhoc: EdhocSession, public val oscore: SecurityContext)
