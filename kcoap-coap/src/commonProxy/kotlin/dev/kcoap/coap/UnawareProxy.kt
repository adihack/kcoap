package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.CoapEndpointConfig
import dev.kcoap.coap.stack.MessageInterceptor
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.time.TimeSource
import kotlinx.coroutines.CoroutineScope

/**
 * A proxy without a security context, for tests: a reverse proxy at [uri] in front of one server, that takes OSCORE
 * messages for ordinary ones and sends them on in blocks of its own, so with Outer Block options (RFC 8613 §4.1.3.4.2:
 * "Proxies MAY fragment an OSCORE message using [RFC7959]"). It is kcoap's own server and client without message security,
 * which know those options from RFC 7959 only.
 *
 * It does not proxy observations: it leaves Outer Observe out, which a proxy may (RFC 8613 §4.1.3.5.1).
 */
internal class UnawareProxy private constructor(
    val uri: String,
    /** The messages between the proxy and the server, in order. */
    val serverSide: List<CoapMessage>,
    /** The messages between the client and the proxy, in order. */
    val clientSide: List<CoapMessage>,
) {
    companion object {
        /** Options of the hop, which the proxy's own server and client set. */
        private val OF_THE_HOP = setOf(
            CoapOptions.OBSERVE, CoapOptions.BLOCK1, CoapOptions.BLOCK2, CoapOptions.SIZE1, CoapOptions.SIZE2,
            CoapOptions.URI_HOST, CoapOptions.URI_PORT,
        ).map { it.number }

        /**
         * Starts one on [network] in front of the server at [target], cutting requests into blocks of [requestBlock]
         * bytes, asking the server for the response in blocks of [responseBlock], and cutting it for the client into
         * blocks of [clientBlock].
         */
        suspend fun start(
            scope: CoroutineScope,
            network: InMemoryNetwork,
            clock: TimeSource,
            target: String,
            requestBlock: Int = 64,
            responseBlock: Int = 128,
            clientBlock: Int = 256,
        ): UnawareProxy {
            val serverSide = mutableListOf<CoapMessage>()
            val clientSide = mutableListOf<CoapMessage>()
            val upstream = CoapClient(
                CoapEndpoint(scope, config(clock, serverSide, 11), network.attach()),
                CoapClientConfig {
                    security = PassThrough
                    preferredBlockSize = requestBlock
                    // An Echo is the client's to answer.
                    echoRetry = false
                },
            )
            val server = CoapUri.parse(target)
            // A response that fits one message goes whole, so its datagrams are small.
            val address = network.attach(maxDatagramSize = clientBlock + 100)
            CoapServer(
                CoapEndpoint(scope, config(clock, clientSide, 12), address),
                CoapServerConfig(maxBlockSize = clientBlock),
            ) {
                // Critical, and Safe-to-Forward: a proxy that does not know them sends them on (RFC 7252 §5.7.1).
                recognize(CoapOptions.OSCORE.number, CoapOptions.EDHOC.number)
                val forward: suspend RequestContext.() -> CoapResponse = { forward(upstream, server, responseBlock) }
                // RFC 8613 §4.2: the outer method is POST, or FETCH with Observe.
                post(forward)
                fetch(forward)
                // EDHOC messages, which go to a resource of their own (RFC 9528 Appendix A.2).
                resource(".well-known") {
                    resource("edhoc") { post(forward) }
                }
            }
            val at = address.localEndpoint
            return UnawareProxy("coap://${at.host}:${at.port}", serverSide, clientSide)
        }

        private suspend fun RequestContext.forward(
            upstream: CoapClient,
            target: CoapUri,
            responseBlock: Int,
        ): CoapResponse {
            val uri = CoapUri(target.scheme, target.host, target.port, options.uriPath)
            val request = CoapRequest.Builder(method, uri).apply {
                val ofTheProxy = OF_THE_HOP + CoapOptions.URI_PATH.number
                this@forward.options.filter { it.number !in ofTheProxy }.let { kept ->
                    options {
                        kept.forEach { add(it) }
                        block2(BlockOption(0, false, BlockOption.sizeExponentFor(responseBlock)))
                    }
                }
                payload = this@forward.payload
            }.build()
            val response = upstream.request(request)
            return response.withOptions {
                val oscore = response.options.firstOrNull { it.number == PassThrough.CARRIED } ?: return@withOptions
                remove(PassThrough.CARRIED)
                add(CoapOption(CoapOptions.OSCORE.number, oscore.value))
            }
        }

        private fun config(clock: TimeSource, messages: MutableList<CoapMessage>, seed: Int) = CoapEndpointConfig {
            timeSource = clock
            random = Random(seed)
            interceptors = listOf(
                object : MessageInterceptor {
                    override fun onSend(to: Endpoint, message: CoapMessage): CoapMessage =
                        message.also { messages += it }

                    override fun onReceive(from: Endpoint, message: CoapMessage): CoapMessage =
                        message.also { messages += it }
                },
            )
        }
    }
}
