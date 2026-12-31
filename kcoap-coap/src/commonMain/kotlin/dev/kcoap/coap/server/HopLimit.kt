package dev.kcoap.coap.server

import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.OptionSet

/** The Hop-Limit option and the 5.08 of RFC 8768, as a proxy treats them. */
internal object HopLimit {
    /** What stands for a Hop-Limit that no request may have. */
    const val INVALID = 0

    /** How large a 5.08 may get when a name is put in front, so that it still fits one message everywhere. */
    private const val MAX_DIAGNOSTIC = 1024

    /**
     * The Hop-Limit of a request with [options], null without one. [INVALID] for a value of 0 or above 255, which
     * "MUST be rejected" with 4.00 (§3), and so for one that is no byte: the option has a length of 1.
     */
    fun of(options: OptionSet): Int? {
        val value = options.first(CoapOptions.HOP_LIMIT.number)?.value ?: return null
        return if (value.size == 1) value[0].toInt() and 0xFF else INVALID
    }

    /**
     * The 5.08 [response] of a server or another proxy as this proxy, called [name], passes it on: with [name] in
     * front of those that are there, where there is room (§4). Null when [name] is one of them already. Such a
     * response went round in a circle, and "MUST NOT" be forwarded.
     */
    fun relayed(response: CoapResponse, name: String): CoapResponse? {
        // Other proxies' text, which need not be UTF-8: what is not does not become a name of ours.
        val names = response.payloadAsText()
        if (names.split(' ').any { it == name }) return null
        val prefix = (if (response.payloadSize == 0) name else "$name ").encodeToByteArray()
        if (prefix.size + response.payloadSize > MAX_DIAGNOSTIC) return response
        return CoapResponse(response.code, response.options, prefix + response.payload)
    }
}
