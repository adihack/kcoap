package dev.kcoap.coap.stack

import kotlinx.coroutines.CompletableDeferred

/** How a [ClientExchange] hands on the responses to its request. */
internal sealed interface ResponseMode {
    /** The first response ends the exchange (RFC 7252 §5.2): an ordinary request. */
    data object Single : ResponseMode

    /**
     * No response is wanted (RFC 7967 §2.1): "the client endpoint SHOULD cease listening to response(s) to the
     * particular request". The exchange ends when the request was acknowledged, or when it went out where nothing
     * acknowledges it. A response that comes before that, in the ACK for one, is handed on, as a server may not know
     * the option.
     */
    data object Unwanted : ResponseMode

    /**
     * No response is wanted either, but the exchange stays open after the request went out, which completes [wentOut],
     * until the first response or until whoever opened it [ends][ClientExchange.finish] it: for a Non-confirmable
     * request in place of which a proxy may ask for an Echo value (RFC 9175 §2.3).
     */
    class Overheard(val wentOut: CompletableDeferred<Unit>) : ResponseMode {
        override fun toString(): String = "Overheard"
    }

    /**
     * Every response is handed on and the exchange stays open until it is cancelled or fails: an
     * observation, whose notifications all answer the registration (RFC 7641 §3.2). A collector that falls
     * more than 64 behind loses the oldest, which §3.3.1 allows, since a newer state replaces them.
     *
     * One that [outlivesItsRequest] was open before: the request, which is somebody else's, only takes over the token
     * of an observation that goes on, whether the request arrives or not.
     *
     * One that [renews] is a registration on the token of an earlier one, which the server may still serve. So until the
     * ACK came a notification may be from that one, and does not say that this request arrived.
     */
    class Stream(val outlivesItsRequest: Boolean = false, val renews: Boolean = false) : ResponseMode {
        override fun toString(): String = "Stream"
    }

    /**
     * Responses, and how the request's transmission ended, go to [inbox] as [ExchangeEvent]s, and the
     * exchange stays open until it is cancelled or ends: a request of a Q-Block body, which may get several
     * responses on one token (RFC 9177 §4.3, §4.4), sharing one inbox with the other requests of its body.
     */
    class Inbox(val inbox: ExchangeInbox) : ResponseMode {
        override fun toString(): String = "Inbox"
    }
}
