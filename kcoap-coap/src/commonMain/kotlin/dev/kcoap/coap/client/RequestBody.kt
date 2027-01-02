package dev.kcoap.coap.client

import dev.kcoap.coap.BodySource
import dev.kcoap.coap.readExactly
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.failureOf

/**
 * The [length] bytes of a request body from [offset] on.
 *
 * @throws CoapException with the source's exception as its cause when it cannot be read.
 */
internal suspend fun BodySource.readForRequest(offset: Long, length: Int): ByteArray = try {
    readExactly(offset, length)
} catch (thrown: Throwable) {
    val e = failureOf(thrown)
    val what = "Could not read the request body at $offset: ${e.message}"
    throw CoapException(what, CoapException.Reason.BLOCKWISE_FAILED, e)
}
