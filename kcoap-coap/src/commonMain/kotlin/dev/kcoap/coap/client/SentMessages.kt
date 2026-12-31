package dev.kcoap.coap.client

import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext

/**
 * Hears of every message that one call sends, before it goes out: a call may take many, one for each block. For a call on
 * behalf of somebody whose messages are counted. When [onMessage] throws, the message is not sent and the call fails
 * with that.
 *
 * An element of the call's coroutine context, so that it reaches every exchange, since they all run in the caller's
 * coroutine.
 */
internal class SentMessages(val onMessage: suspend () -> Unit) : AbstractCoroutineContextElement(SentMessages) {
    companion object Key : CoroutineContext.Key<SentMessages>
}
