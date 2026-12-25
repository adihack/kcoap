package dev.kcoap.coap.client

import dev.kcoap.coap.stack.BoundEcho

/**
 * The last Echo value that the server of one request asked for, which all further blocks of its body carry (RFC 9175
 * §2.3: "MAY include the same Echo option value in several different requests"). Without it a resource that asks for
 * fresh requests would cost one round trip more for every block. Used by the one coroutine that sends the request.
 */
internal class CarriedEcho {
    var echo: BoundEcho? = null

    /** The bytes of the value, 0 without one. */
    val size: Int get() = echo?.value?.size ?: 0
}
