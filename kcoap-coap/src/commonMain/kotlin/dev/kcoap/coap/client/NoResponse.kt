package dev.kcoap.coap.client

import dev.kcoap.coap.OptionSet

/** The No-Response value that suppresses every class of responses there is: 2.xx, 4.xx and 5.xx (RFC 7967 §2.1). */
internal const val NO_RESPONSE_AT_ALL: Int = 26

/** Whether the No-Response option asks for no response of any class, so that nobody waits for one (RFC 7967 §2.1). */
internal val OptionSet.wantsNoResponse: Boolean
    get() = (noResponse ?: 0) and NO_RESPONSE_AT_ALL == NO_RESPONSE_AT_ALL
