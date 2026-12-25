package dev.kcoap.coap.stack

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.common.ByteArrayBuilder
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Fetches the rest of a protected response that a proxy cut into blocks (Outer Block2, RFC 8613 §4.1.3.4.2, §8.4.1;
 * ADR 0022), so that message security gets the whole message. Below message security, unlike the Block2 transfers of
 * `BlockwiseClient`: [request] is the request as it went on the wire, and each block is asked for with its options
 * and a Block2 option (RFC 7959 §2.4). That protects nothing anew and takes no sequence number, and a server that gets
 * such a request, instead of the proxy that has the response, refuses it as a replay.
 *
 * Nobody has verified the blocks. What a forger can cause is bounded: [maxSize] bytes, kept as they come whatever
 * Size2 announces, one request per block of a full size, and EXCHANGE_LIFETIME for all of it.
 */
internal class OuterBlockResponse(
    private val endpoint: CoapEndpoint,
    private val exchange: ClientExchange,
    private val request: CoapMessage,
    private val maxSize: Int,
) {
    /**
     * The response that starts with [first], as if it had come in one message; or the answer to a request for a block, when
     * that is not protected: an error of the proxy, or the server's to what it takes for a replay, which then is the
     * answer to the request.
     *
     * @throws MessageSecurityException when the blocks do not make one message of at most [maxSize] bytes.
     * @throws CoapException when the request for a block gets no answer.
     */
    suspend fun complete(first: CoapMessage): CoapMessage {
        val lifetime = endpoint.parameters.exchangeLifetime
        return withTimeoutOrNull(lifetime) { assemble(first) }
            ?: throw MessageSecurityException("Its other blocks did not come within $lifetime")
    }

    private suspend fun assemble(first: CoapMessage): CoapMessage {
        val body = ByteArrayBuilder()
        var last = add(first, body)
        while (last.more) {
            val response = ask(BlockOption(body.size.toLong() / last.size, false, last.sizeExponent))
            if (CoapOptions.OSCORE.number !in response.options) return response
            if (!isSameMessage(first, response)) throw MessageSecurityException("Its blocks are of different messages")
            last = add(response, body)
        }
        return first.toBuilder().apply {
            payload = body.toByteArray()
            options {
                remove(CoapOptions.BLOCK2.number)
                remove(CoapOptions.SIZE2.number)
            }
        }.build()
    }

    /** Appends the payload of [response], the next block, to [body], and returns its Block2 option. */
    private fun add(response: CoapMessage, body: ByteArrayBuilder): BlockOption {
        val block = response.options.block2 ?: throw MessageSecurityException("One of its blocks lacks Block2")
        // RFC 7959 §2.2: SZX 7 is reserved, and BERT on RFC 8323 transports only.
        val isReserved = block.isBert && !exchange.link.limits.isReliable
        if (isReserved || block.offset != body.size.toLong() || !Blockwise.fills(block, response.payloadSize)) {
            throw MessageSecurityException(
                "Block $block with ${response.payloadSize} bytes does not continue it at ${body.size}",
            )
        }
        // RFC 8613 §4.1.3.4.2: a message of more than MAX_UNFRAGMENTED_SIZE SHALL be discarded.
        if (body.size + response.payloadSize > maxSize) {
            throw MessageSecurityException("It has more than $maxSize bytes")
        }
        body.append(response.payload)
        return block
    }

    /**
     * RFC 7959 §2.4: the ETags of all blocks must match. A proxy may not set one, but the OSCORE option comes from the server
     * and tells two notifications apart. Decryption finds whatever else is mixed up.
     */
    private fun isSameMessage(first: CoapMessage, other: CoapMessage): Boolean = first.code == other.code &&
        first.options.oscore.contentEquals(other.options.oscore) &&
        first.options.etags.firstOrNull().contentEquals(other.options.etags.firstOrNull())

    private suspend fun ask(block: BlockOption): CoapMessage {
        val followUp = request.toBuilder().apply {
            // RFC 8132 §2: the body is part of what a FETCH asks for. A POST leaves it out (RFC 7959 §2.7).
            if (request.code != CoapCode.FETCH) payload = ByteArray(0)
            options {
                // RFC 7959 §2.6: the later blocks of a notification are plain responses.
                remove(CoapOptions.OBSERVE.number)
                block2(block)
            }
        }.build()
        // Without message security, whose part this is, and with its place: the request it belongs to has one already.
        val opened = endpoint.openExchange(
            exchange.peer, followUp, confirmable = request.type == CoapMessageType.CON, security = null,
            recognizedOptions = RECOGNIZED_OPTIONS, isForSecurity = true,
        )
        return endpoint.awaitResponse(opened, endpoint.parameters.exchangeLifetime)
    }

    companion object {
        private val RECOGNIZED_OPTIONS = ClientExchange.BLOCKWISE_OPTIONS + CoapOptions.OSCORE.number

        /**
         * Whether [response], to a protected request, is the first of several outer blocks. Any other response is message
         * security's to judge, which takes no notice of Outer Block options.
         */
        fun startsWith(response: CoapMessage): Boolean {
            val option = response.options.first(CoapOptions.BLOCK2.number) ?: return false
            if (!option.hasRegisteredLength || CoapOptions.OSCORE.number !in response.options) return false
            val block = BlockOption.fromUint(option.uintValue())
            return block.number == 0L && block.more
        }
    }
}
