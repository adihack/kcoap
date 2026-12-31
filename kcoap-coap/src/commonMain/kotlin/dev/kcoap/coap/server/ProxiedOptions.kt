package dev.kcoap.coap.server

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOption
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.OptionDefinition
import dev.kcoap.coap.OptionSet
import dev.kcoap.coap.client.wantsNoResponse
import dev.kcoap.transport.Endpoint

/**
 * Which options a proxy passes on (RFC 7252 §5.4.2, §5.7.1). The number of an option says whether that is safe for
 * one that the proxy does not know. What is safe goes on as it is, known or not, critical or not, also If-Match,
 * Accept, OSCORE and EDHOC. What is unsafe and not known here makes a request a 4.02 and a response a 5.02.
 */
internal object ProxiedOptions {
    /** The unsafe options of a request that the proxy knows. It uses all of them up but Max-Age. */
    private val KNOWN_IN_REQUEST = numbers(
        CoapOptions.URI_HOST, CoapOptions.URI_PORT, CoapOptions.URI_PATH, CoapOptions.URI_QUERY, CoapOptions.PROXY_URI,
        CoapOptions.PROXY_SCHEME, CoapOptions.OBSERVE, CoapOptions.MAX_AGE, CoapOptions.BLOCK1, CoapOptions.BLOCK2,
        CoapOptions.NO_RESPONSE,
    )

    /** What says where a request goes. */
    private val TARGET = numbers(
        CoapOptions.URI_HOST, CoapOptions.URI_PORT, CoapOptions.URI_PATH, CoapOptions.URI_QUERY, CoapOptions.PROXY_URI,
        CoapOptions.PROXY_SCHEME,
    )

    /**
     * What belongs to the client's side alone: block-wise transfer (RFC 7959 §2.10) with the tag of its operations
     * (RFC 9175 §3.5.2) and Observe (RFC 7641 §5). Hop-Limit and No-Response are written anew.
     */
    private val OF_ONE_SIDE = numbers(
        CoapOptions.BLOCK1, CoapOptions.BLOCK2, CoapOptions.SIZE1, CoapOptions.SIZE2, CoapOptions.REQUEST_TAG,
        CoapOptions.OBSERVE, CoapOptions.HOP_LIMIT, CoapOptions.NO_RESPONSE,
    )

    /** The unsafe options of a response that the proxy knows. */
    private val KNOWN_IN_RESPONSE =
        numbers(CoapOptions.OBSERVE, CoapOptions.MAX_AGE, CoapOptions.BLOCK1, CoapOptions.BLOCK2)

    private fun numbers(vararg options: OptionDefinition): Set<Int> = options.map { it.number }.toSet()

    private fun isUnsafe(number: Int): Boolean = number and 2 != 0

    /** Whether the proxy's client takes a response with the critical option [number]. */
    fun isRecognizedInResponse(number: Int): Boolean = !isUnsafe(number) || number in KNOWN_IN_RESPONSE

    /** The numbers of the options for which a request with [options] does not go on. */
    fun refusedIn(options: OptionSet): List<Int> = refused(options, KNOWN_IN_REQUEST)

    /** Whether where a request with [options] goes can be read. */
    fun hasReadableTarget(options: OptionSet): Boolean =
        refused(options.filter { it.number in TARGET }, TARGET).isEmpty()

    /**
     * The unsafe options that are not [known], or have to be treated so: with a length that their definition does not
     * have (§5.4.3), a text that is no UTF-8 (§3.2), or repeated without being repeatable (§5.4.5).
     */
    private fun refused(options: Iterable<CoapOption>, known: Set<Int>): List<Int> {
        val seen = HashSet<Int>()
        return options.filter { option ->
            val isIllegalRepeat = !seen.add(option.number) && option.definition?.repeatable == false
            isUnsafe(option.number) && (option.number !in known || !option.isWellFormed || isIllegalRepeat)
        }.map { it.number }.distinct()
    }

    /**
     * [request], whole, as it goes on to [target] at [destination]: with [hopLimit], and with the Observe value
     * [observe] if it has one. [isOwnEcho] says of an Echo value that this proxy made it, for the client's address,
     * so it ends here (RFC 9175 §2.3).
     */
    fun request(
        request: CoapMessage,
        target: CoapUri,
        destination: Endpoint.Udp,
        hopLimit: Int,
        observe: Long?,
        isOwnEcho: (ByteArray) -> Boolean,
    ): CoapMessage = CoapMessage.request(request.code) {
        options {
            addAll(target.toOptions(destination.host, destination.port))
            addAll(
                request.options.filter {
                    val endsHere = it.number in TARGET || it.number in OF_ONE_SIDE ||
                        (it.number == CoapOptions.ECHO.number && isOwnEcho(it.value))
                    !endsHere
                },
            )
            hopLimit(hopLimit)
            observe?.let { observe(it) }
            // The proxy answers for what was asked for in part, but then has to know the answer (RFC 7967 §2).
            if (request.options.wantsNoResponse) noResponse(checkNotNull(request.options.noResponse))
        }
        payload = request.payload
    }

    /**
     * Whether a response with [options] goes to the client even if that asked for none, as a server may do (RFC 7967
     * §1.1): one with Echo, since a client that never sees it cannot be served, and an OSCORE message, as the proxy
     * does not know what it says.
     */
    fun ignoresNoResponse(options: OptionSet): Boolean =
        CoapOptions.ECHO.number in options || CoapOptions.OSCORE.number in options

    /**
     * The whole [response] of a server as it goes on to the client, or null when it cannot (§5.7.1): for an unsafe
     * option that the proxy does not know, or a 2.31, which answers a block and no request (RFC 7959 §2.9.1).
     */
    fun response(response: CoapResponse): CoapResponse? {
        if (refused(response.options, KNOWN_IN_RESPONSE).isNotEmpty() || response.code == CoapCode.CONTINUE) return null
        return response.withOptions {
            val isTooLarge = response.code == CoapCode.REQUEST_ENTITY_TOO_LARGE
            // Size1 says how large the request may be (RFC 7959 §2.9.3), wherever that was found out.
            for (number in OF_ONE_SIDE) if (!(isTooLarge && number == CoapOptions.SIZE1.number)) remove(number)
        }
    }
}
