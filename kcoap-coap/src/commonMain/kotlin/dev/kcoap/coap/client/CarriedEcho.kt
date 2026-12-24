package dev.kcoap.coap.client

import dev.kcoap.coap.CoapMessage

/**
 * The last Echo value that the server of one request asked for, which all further blocks of its body carry (RFC 9175
 * §2.3: "MAY include the same Echo option value in several different requests"). Without it a resource that asks for
 * fresh requests would cost one round trip more for every block. Used by the one coroutine that sends the request.
 *
 * It is not kept beyond the request: a value may only go back over the security association it came from, and the client
 * cannot see when that is replaced (ADR 0021).
 */
internal class CarriedEcho {
    var value: ByteArray? = null

    /** The bytes of [value], 0 without one. */
    val size: Int get() = value?.size ?: 0
}

/** This request with the Echo value [echo] (RFC 9175 §2.2). */
internal fun CoapMessage.withEcho(echo: ByteArray): CoapMessage = toBuilder().options { echo(echo) }.build()
