package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * A call that began under message security ends under it, also when the client may send unprotected requests and its
 * protection for the server is removed while the blocks of the call are under way.
 */
class ProtectedToTheEndTest {
    /** Protects the first [left] requests, and lets the later ones go out unprotected, as after a removal. */
    private class Removed(var left: Int) : SimpleClientSecurity {
        private val context = ClientSide()

        override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? =
            if (left > 0) context.scope else CacheScope.Unprotected

        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest? = if (left-- > 0) context.protectRequest(request, peer, maxMessageSize) else null
    }

    /** Has another context for the second request, which cannot stand in for the first one, and none for the third. */
    private class ReplacedAndRemoved : SimpleClientSecurity {
        private val contexts = ArrayDeque(List(2) { ClientSide(protectsInSameContext = false) })

        override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? =
            contexts.firstOrNull()?.scope ?: CacheScope.Unprotected

        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest? = contexts.removeFirstOrNull()?.protectRequest(request, peer, maxMessageSize)
    }

    private class Large : ObservableResource("large") {
        var state = 'a'

        override suspend fun handleGet(context: RequestContext): CoapResponse =
            CoapResponse.content(state.toString().repeat(SIZE))

        override suspend fun handlePut(context: RequestContext): CoapResponse = CoapResponse.changed()
    }

    private val large = Large()

    private suspend fun StackFixture.secureServer(): CoapServer = server(
        CoapServerConfig(
            security = ServerSide(),
            qBlock = QBlockServerConfig(isEnabled = true, withMessageSecurity = true),
        ),
    ) { add(large) }

    /** Requests that went out without protection. */
    private fun StackFixture.inPlaintext(client: CoapClient): List<CoapMessage> =
        sentBy(client.endpoint).filter { it.code.isRequest && CoapOptions.OSCORE.number !in it.options }

    private suspend fun TestScope.failsProtected(
        qBlock: QBlockClientConfig = QBlockClientConfig(),
        security: ClientMessageSecurity = Removed(left = 2),
        call: suspend CoapClient.(String) -> CoapResponse,
    ) {
        val fixture = StackFixture(this)
        val server = fixture.secureServer()
        val client = fixture.client(
            CoapClientConfig {
                this.security = security
                this.qBlock = qBlock
            },
        )
        val result = runCatching { client.call(fixture.uri(server, "/large")) }

        assertEquals(emptyList(), fixture.inPlaintext(client))
        assertEquals(CoapException.Reason.SECURITY, assertIs<CoapException>(result.exceptionOrNull()).reason)
    }

    @Test
    fun theRestOfAnUploadIsNotSentInPlaintext() = runTest {
        failsProtected { put(it, ByteArray(SIZE), ContentFormat.OCTET_STREAM) }
    }

    @Test
    fun theRestOfADownloadIsNotAskedForInPlaintext() = runTest {
        failsProtected { get(it) }
    }

    @Test
    fun theRestOfAQBlockUploadIsNotSentInPlaintext() = runTest {
        val qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, withMessageSecurity = true)
        failsProtected(qBlock) { put(it, ByteArray(SIZE), ContentFormat.OCTET_STREAM) }
    }

    @Test
    fun anUploadThatBeginsAgainInANewContextDoesNotDoSoInPlaintext() = runTest {
        failsProtected(security = ReplacedAndRemoved()) { put(it, ByteArray(SIZE), ContentFormat.OCTET_STREAM) }
    }

    @Test
    fun aDownloadThatBeginsAgainInANewContextDoesNotDoSoInPlaintext() = runTest {
        failsProtected(security = ReplacedAndRemoved()) { get(it) }
    }

    @Test
    fun theBodyOfAProtectedNotificationIsNotAskedForInPlaintext() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.secureServer()
        val security = Removed(left = Int.MAX_VALUE)
        val client = fixture.client(CoapClientConfig { this.security = security })
        val received = mutableListOf<String>()
        var failure: Throwable? = null
        backgroundScope.launch {
            try {
                client.observe(fixture.uri(server, "/large")).collect { received += it.payloadAsText() }
            } catch (e: CoapException) {
                failure = e
            }
        }
        delay(1.seconds)
        assertEquals(listOf("a".repeat(SIZE)), received)

        security.left = 0
        large.state = 'b'
        large.notifyObservers()
        delay(1.seconds)

        assertEquals(emptyList(), fixture.inPlaintext(client))
        assertEquals(CoapException.Reason.SECURITY, assertIs<CoapException>(failure).reason)
    }

    /**
     * The probe for Q-Block is no request of the call it goes ahead of: one that the layer leaves unprotected on
     * purpose, as that of an EDHOC handshake, goes out although the probe was protected.
     */
    @Test
    fun aRequestThatIsToGoUnprotectedDoesSoAfterAProtectedProbe() = runTest {
        val fixture = StackFixture(this)
        val config = CoapServerConfig(
            security = ServerSide(),
            qBlock = QBlockServerConfig(isEnabled = true, withMessageSecurity = true),
        )
        val server = fixture.server(config) {
            resource("handshake") {
                access = AccessPolicy.Public
                post { CoapResponse.changed() }
            }
        }
        val context = ClientSide()
        val security = object : SimpleClientSecurity {
            override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? =
                if (isHandshake(request)) CacheScope.Unprotected else context.cacheScope(request, peer)

            override suspend fun protectRequest(
                request: CoapMessage,
                peer: Endpoint,
                maxMessageSize: Int,
            ): ProtectedRequest? =
                if (isHandshake(request)) null else context.protectRequest(request, peer, maxMessageSize)

            private fun isHandshake(request: CoapMessage) = request.options.path == "/handshake"
        }
        val client = fixture.client(
            CoapClientConfig {
                this.security = security
                qBlock = QBlockClientConfig(QBlockMode.PROBE, withMessageSecurity = true)
            },
        )
        val response = client.post(fixture.uri(server, "/handshake"), "message_1".encodeToByteArray())

        assertEquals(CoapCode.CHANGED, response.code)
        assertEquals(1, context.protects, "the probe")
    }

    /** A new call may go out unprotected, as the layer says. */
    @Test
    fun theNextCallTakesTheAnswerOfTheLayer() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server { add(large) }
        val client = fixture.client(CoapClientConfig { security = Removed(left = 0) })

        assertEquals(CoapCode.CHANGED, client.put(fixture.uri(server, "/large"), ByteArray(SIZE), 42).code)
    }

    private companion object {
        const val SIZE = 5000
    }
}
