package dev.kcoap.coap

import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.security.SecurityIdentity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.transport.Endpoint

internal data class ToyIdentity(val kid: Byte) : SecurityIdentity {
    override val description: String get() = "kid $kid"
}

/**
 * Marks the messages of a toy layer that leaves them readable; elective, from the numbers for experiments (RFC 7252 §12.2).
 * The OSCORE option does not do for that: the stack takes a Block option next to it for a proxy's (RFC 8613 §4.1.3.4.2).
 */
internal const val TOY_MARK: Int = 65_008

/**
 * A toy protection for tests of what surrounds message security: the inner message (code, options, payload) is encoded
 * and XORed into the payload of an outer POST or 2.04 with an OSCORE option, as OSCORE moves Class E options inside.
 */
internal object Toy {
    const val KEY: Byte = 0x5A

    /** What a proxy is told, which stays readable (RFC 8613 §4.1.2). */
    private val FOR_A_PROXY =
        setOf(CoapOptions.URI_HOST, CoapOptions.URI_PORT, CoapOptions.PROXY_SCHEME).map { it.number }

    fun seal(inner: CoapMessage, outerCode: CoapCode, kid: ByteArray): CoapMessage {
        val isProxied = inner.options.proxyScheme != null
        val (readable, hidden) = inner.options.partition { isProxied && it.number in FOR_A_PROXY }
        val message = CoapMessage(CoapMessageType.CON, inner.code, 0, ByteArray(0), OptionSet.of(hidden), inner.payload)
        val plaintext = UdpMessageCodec.encode(message)
        return CoapMessage.build {
            type = inner.type
            messageId = inner.messageId
            token = inner.token
            code = outerCode
            options {
                addAll(readable)
                oscore(kid)
                // RFC 8613 §4.1.3.5: an Outer Observe lets intermediaries see notifications.
                inner.options.observe?.let { observe(it) }
            }
            payload = ByteArray(plaintext.size) { (plaintext[it].toInt() xor KEY.toInt()).toByte() }
        }
    }

    fun open(outer: CoapMessage): CoapMessage {
        val plaintext = outer.payload.map { (it.toInt() xor KEY.toInt()).toByte() }.toByteArray()
        val inner = try {
            UdpMessageCodec.decode(plaintext)
        } catch (e: Exception) {
            throw MessageSecurityException("Decryption failed", CoapCode.BAD_REQUEST, "Decryption failed", e)
        }
        return CoapMessage(outer.type, inner.code, outer.messageId, outer.token, inner.options, inner.payload)
    }
}

/** The client's side of [Toy], with the context [kid]. */
internal class ClientSide(
    private val kid: Byte = 1,
    private val protectsInSameContext: Boolean = true,
) : SimpleClientSecurity {
    /** What names the context: another one is a context established anew, and null a layer that names none. */
    var scope: CacheScope? = CacheScope()

    /** Whether it names the context before it protects a request, and not only with the protected one. */
    var answersBeforehand = true

    /** Runs once the stack asked for [scope], before it has the request protected. */
    var onAsked: () -> Unit = {}
    var protects = 0
    var unprotects = 0
    var failNextResponse = false

    /** The token of each request as the stack handed it over, in hex. */
    val tokens = mutableListOf<String>()

    override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? =
        scope.takeIf { answersBeforehand }.also { onAsked() }

    override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int): ProtectedRequest {
        protects++
        tokens += request.tokenHex
        val outerCode = if (request.options.observe != null) CoapCode.FETCH else CoapCode.POST
        val sealed = Toy.seal(request, outerCode, byteArrayOf(kid))
        return object : SimpleProtected {
            override val message: CoapMessage = sealed
            override val cacheScope: CacheScope? = scope

            override suspend fun protectInSameContext(request: CoapMessage, maxMessageSize: Int): ProtectedRequest? =
                if (protectsInSameContext) protectRequest(request, peer, maxMessageSize) else null

            override suspend fun unprotectResponse(response: CoapMessage): ResponseVerification {
                unprotects++
                if (failNextResponse) {
                    failNextResponse = false
                    throw MessageSecurityException("Replayed")
                }
                if (CoapOptions.OSCORE.number !in response.options) {
                    // As OSCORE does (RFC 8613 §8.2): an unprotected error is handed on unverified.
                    if (response.code.isClientError || response.code.isServerError) {
                        return ResponseVerification.Unverified(response, "unprotected ${response.code}")
                    }
                    throw MessageSecurityException("Unprotected response")
                }
                return ResponseVerification.Verified(Toy.open(response))
            }
        }
    }
}

/** The server's side of [Toy], with a context for each of [kids]. */
internal class ServerSide(private val challengeFirst: Boolean = false, private val kids: Set<Byte> = setOf(1)) : ServerMessageSecurity {
    var protects = 0
    var challenged = 0

    override suspend fun unprotectRequest(request: CoapMessage, peer: Endpoint): UnprotectedRequest? {
        val kid = request.options.oscore ?: return null
        if (kid.singleOrNull() !in kids) {
            throw MessageSecurityException("No context", CoapCode.UNAUTHORIZED, "Security context not found")
        }
        val inner = Toy.open(request)
        val needsChallenge = challengeFirst && inner.options.echo == null
        if (needsChallenge) challenged++
        return object : SimpleUnprotected {
            override val message: CoapMessage = inner
            override val identity: SecurityIdentity = ToyIdentity(kid[0])
            override val challenge: CoapMessage? = if (needsChallenge) {
                CoapMessage.response(inner, CoapCode.UNAUTHORIZED) { options { echo("fresh".encodeToByteArray()) } }
            } else {
                null
            }

            override suspend fun protectResponse(response: CoapMessage): CoapMessage {
                protects++
                val outerCode = if (response.options.observe != null) CoapCode.CONTENT else CoapCode.CHANGED
                return Toy.seal(response, outerCode, ByteArray(0))
            }
        }
    }
}
