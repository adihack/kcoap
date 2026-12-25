package dev.kcoap.transport.ktor

import dev.kcoap.transport.CoapScheme
import java.lang.reflect.Method
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLParameters

/**
 * The application protocol of a TLS connection (ALPN, RFC 7301), which RFC 8323 §8.2 wants to be `coap`. JSSE has it
 * since Java 9 and on Android since API level 29. kcoap's Android minimum is lower, so the two methods are looked up by
 * name, and where they are missing TLS works without ALPN.
 */
internal class Alpn(private val setProtocols: Method?, private val getProtocol: Method?) {
    val isSupported: Boolean get() = setProtocols != null && getProtocol != null

    /** Has the client offer `coap`, or the server select it and refuse clients that offer other protocols only. */
    fun configure(parameters: SSLParameters) {
        setProtocols?.invoke(parameters, arrayOf(CoapScheme.ALPN))
    }

    /** Whether the handshake of [engine] settled on `coap`. */
    fun isCoap(engine: SSLEngine): Boolean = getProtocol?.invoke(engine) == CoapScheme.ALPN

    companion object {
        val Platform: Alpn = Alpn(
            find(SSLParameters::class.java, "setApplicationProtocols", Array<String>::class.java),
            find(SSLEngine::class.java, "getApplicationProtocol"),
        )

        fun find(type: Class<*>, name: String, vararg parameters: Class<*>): Method? = try {
            type.getMethod(name, *parameters)
        } catch (e: NoSuchMethodException) {
            null
        }

        /** Whether RFC 8323 §8.2 lets [port] do without ALPN: only on 5684 is `coaps+tcp` implied. */
        fun isOptionalOn(port: Int): Boolean = port == CoapScheme.COAPS_TCP.defaultPort
    }
}
