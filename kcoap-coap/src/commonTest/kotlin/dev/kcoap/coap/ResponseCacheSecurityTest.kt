package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.security.SecurityIdentity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * Whose responses a client with a response cache hands to whom: only those of the same security context (RFC 7252 §11.2).
 * The toy layer protects nothing. It marks a message with an option that holds the role of the context, so that the
 * server answers for that role, and the test decides which context protects which exchange. What it shows is which response
 * the client serves and stores, not whether it verifies.
 */
class ResponseCacheSecurityTest {
    /** One security context. Two of one [role] are still two: the second was established anew. */
    private class Context(val role: Char, val scope: CacheScope? = CacheScope())

    /** [context] protects the requests, or nothing does while it is null. */
    private class ClientLayer(var context: Context?) : SimpleClientSecurity {
        /** What a lookup is told. */
        var lookup: suspend () -> CacheScope? = { context.let { if (it == null) CacheScope.Unprotected else it.scope } }

        /** The contexts for the next exchanges, in place of [context]. */
        val next = ArrayDeque<Context?>()

        /** Runs before each request is protected. */
        var protecting: suspend (CoapMessage) -> Unit = {}

        override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? = lookup()

        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest? {
            protecting(request)
            val used = (if (next.isEmpty()) context else next.removeFirst()) ?: return null
            return object : SimpleProtected {
                override val message = request.toBuilder().options { add(CoapOption(TOY_MARK, byteArrayOf(used.role.code.toByte()))) }.build()

                override val cacheScope: CacheScope? get() = used.scope

                override suspend fun unprotectResponse(response: CoapMessage): ResponseVerification {
                    if (TOY_MARK !in response.options) return ResponseVerification.Unverified(response, "unprotected")
                    return ResponseVerification.Verified(response.toBuilder().options { remove(TOY_MARK) }.build())
                }
            }
        }
    }

    private data class Role(val name: Char) : SecurityIdentity {
        override val description: String get() = "role $name"
    }

    private object ServerLayer : ServerMessageSecurity {
        override suspend fun unprotectRequest(request: CoapMessage, peer: Endpoint): UnprotectedRequest? {
            val role = (request.options.first(TOY_MARK) ?: return null).value.single().toInt().toChar()
            if (role == UNKNOWN) throw MessageSecurityException("No context", CoapCode.UNAUTHORIZED, "No context")
            return object : SimpleUnprotected {
                override val message = request.toBuilder().options { remove(TOY_MARK) }.build()
                override val identity: SecurityIdentity = Role(role)

                override suspend fun protectResponse(response: CoapMessage): CoapMessage =
                    response.toBuilder().options { add(CoapOption(TOY_MARK, ByteArray(0))) }.build()
            }
        }
    }

    private val admin = Context('a')
    private val guest = Context('g')

    /** The resource "r" says how often it ran and for which role, "2 for a"; "other" is another one. */
    private class Setup(val fixture: StackFixture, val client: CoapClient, val layer: ClientLayer, val uri: String) {
        private val sent get() = fixture.sentBy(client.endpoint).count { it.isRequest }

        suspend fun get(): String = client.get(uri).payloadAsText()

        /** GETs "r" as [context]: the body, and whether it took a message. */
        suspend fun getAs(context: Context?): Pair<String, Boolean> {
            layer.context = context
            val before = sent
            return get() to (sent > before)
        }

        /** Whether the client has a response to serve as [context], which it then does without a message. */
        suspend fun assertServes(body: String, context: Context?) = assertEquals(body to false, getAs(context))

        suspend fun assertAsks(body: String, context: Context?) = assertEquals(body to true, getAs(context))
    }

    private suspend fun TestScope.setup(
        context: Context? = admin,
        size: Int = 0,
        configure: CoapClientConfig.Builder.() -> Unit = {},
        answer: RequestContext.(CoapResponse) -> CoapResponse = { it },
    ): Setup {
        val fixture = StackFixture(this)
        var runs = 0
        val server = fixture.server(CoapServerConfig(security = ServerLayer, amplification = AmplificationPolicy.OFF)) {
            resource("r") {
                access = AccessPolicy.Public
                get {
                    val role = (securityIdentity as Role?)?.name ?: "nobody"
                    // Later blocks run it too, and must give the same body.
                    if ((message.options.block2?.number ?: 0L) == 0L) runs++
                    answer(CoapResponse.content("$runs for $role".padEnd(size)))
                }
                put { CoapResponse.changed() }
            }
            resource("other") {
                access = AccessPolicy.Public
                get { CoapResponse.content("other") }
                put { CoapResponse.changed() }
            }
        }
        val layer = ClientLayer(context)
        val client = fixture.client(
            CoapClientConfig {
                security = layer
                responseCache = ResponseCacheConfig()
                configure()
            },
        )
        return Setup(fixture, client, layer, fixture.uri(server, "/r"))
    }

    @Test
    fun aProtectedResponseIsServedToItsContext() = runTest {
        val setup = setup()

        setup.assertAsks("1 for a", admin)
        setup.assertServes("1 for a", admin)
    }

    @Test
    fun rfc7252Section11_2EveryContextHasItsOwnResponses() = runTest {
        val setup = setup()

        setup.assertAsks("1 for a", admin)
        setup.assertAsks("2 for g", guest)
        setup.assertServes("1 for a", admin)
        setup.assertServes("2 for g", guest)
    }

    @Test
    fun aContextEstablishedAnewStartsWithNothing() = runTest {
        val setup = setup()
        setup.assertAsks("1 for a", admin)
        setup.assertServes("1 for a", admin)

        setup.assertAsks("2 for a", Context(admin.role))
    }

    @Test
    fun aProtectedResponseIsNotServedUnprotected() = runTest {
        val setup = setup()
        setup.assertAsks("1 for a", admin)
        setup.assertServes("1 for a", admin)

        setup.assertAsks("2 for nobody", null)
    }

    @Test
    fun anUnprotectedResponseIsNotServedToAContext() = runTest {
        val setup = setup()
        setup.assertAsks("1 for nobody", null)
        setup.assertServes("1 for nobody", null)

        setup.assertAsks("2 for a", admin)
        setup.assertServes("1 for nobody", null)
    }

    @Test
    fun aLayerWithoutScopesGetsNoCache() = runTest {
        val plain = object : SimpleClientSecurity {
            val layer = ClientLayer(admin)

            override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int) =
                layer.protectRequest(request, peer, maxMessageSize)
        }
        val setup = setup(configure = { security = plain })

        assertEquals(listOf("1 for a", "2 for a"), listOf(setup.get(), setup.get()))
    }

    /** A decorator that passes on only one of the two members: nothing is served, and nothing stored either. */
    @Test
    fun oneOfTheTwoScopesIsNotEnough() = runTest {
        val setup = setup()
        setup.assertAsks("1 for a", admin)
        setup.assertServes("1 for a", admin)

        val lookup = setup.layer.lookup
        setup.layer.lookup = { null }
        setup.assertAsks("2 for a", admin)
        setup.layer.lookup = lookup
        setup.assertServes("1 for a", admin)

        val half = Context('h', scope = null)
        setup.layer.lookup = { guest.scope }
        setup.assertAsks("3 for h", half)
        setup.assertAsks("4 for h", half)
        setup.layer.lookup = lookup
        setup.assertAsks("5 for g", guest)
    }

    @Test
    fun aLookupThatFailsGoesPastTheCache() = runTest {
        val failures = listOf<() -> Nothing>(
            { throw MessageSecurityException("No context") },
            { throw IllegalStateException("Broken") },
            { throw CancellationException("Not the caller's") },
            // On js and wasmJs an error of JavaScript, as WebCrypto may throw, which is no Exception.
            { throwNativeError() },
        )
        for (fail in failures) {
            val setup = setup()
            setup.assertAsks("1 for a", admin)
            setup.assertServes("1 for a", admin)

            val lookup = setup.layer.lookup
            setup.layer.lookup = { fail() }
            setup.assertAsks("2 for a", admin)

            setup.layer.lookup = lookup
            setup.assertServes("1 for a", admin)
        }
    }

    @Test
    fun aLookupThatHangsDoesNotHoldTheCall() = runTest {
        val setup = setup(configure = { requestTimeout = 5.seconds })
        setup.layer.lookup = { awaitCancellation() }

        setup.assertAsks("1 for a", admin)

        assertEquals(5, testScheduler.currentTime / 1000, "it had the time a request has to go out")
    }

    @Test
    fun aCallerCancelledDuringTheLookupIsCancelled() = runTest {
        val setup = setup()
        setup.layer.lookup = { awaitCancellation() }
        val call = async { setup.get() }
        delay(1.seconds)

        call.cancelAndJoin()

        assertFailsWith<CancellationException> { call.await() }
        assertEquals(emptyList(), setup.fixture.traffic)
    }

    @Test
    fun aSwitchAfterTheLookupStoresNothing() = runTest {
        val setup = setup()
        setup.layer.next += guest
        setup.assertAsks("1 for g", admin)

        setup.assertAsks("2 for a", admin)
        setup.assertServes("2 for a", admin)
        setup.assertAsks("3 for g", guest)
    }

    @Test
    fun aSwitchToNoProtectionAfterTheLookupStoresNothing() = runTest {
        val setup = setup()
        setup.layer.next += null
        setup.assertAsks("1 for nobody", admin)

        setup.assertAsks("2 for a", admin)
        setup.assertServes("2 for a", admin)
        setup.assertAsks("3 for nobody", null)
    }

    /** A body whose later blocks would go out in another context is fetched again, whole, in one. */
    @Test
    fun aSwitchBetweenTwoBlocksStoresTheBodyOfOneContext() = runTest {
        // Of three blocks: to another context at the end, and there and back.
        for (contexts in listOf(listOf(admin, admin, guest), listOf(admin, guest))) {
            val setup = setup(size = 3000) { it.withOptions { etag(byteArrayOf(1)) } }
            setup.layer.next += contexts
            setup.assertAsks("2 for a".padEnd(3000), admin)
            assertEquals(0, setup.layer.next.size, "each block was an exchange")

            setup.assertServes("2 for a".padEnd(3000), admin)
            setup.assertAsks("3 for g".padEnd(3000), guest)
        }
    }

    /** The context changes at every second block, so that the body is not whole in one however often it begins again. */
    @Test
    fun aSwitchBetweenTwoBlocksOfEveryAttemptStoresNothing() = runTest {
        val setup = setup(size = 3000) { it.withOptions { etag(byteArrayOf(1)) } }
        // It begins again twice, as after a change of the representation.
        repeat(3) { setup.layer.next += listOf(admin, guest) }
        assertFailsWith<CoapException> { setup.getAs(admin) }
        assertEquals(0, setup.layer.next.size, "each block was an exchange")
        assertEquals(0, checkNotNull(setup.client.caching).store.sizes().entries)

        setup.assertAsks("4 for a".padEnd(3000), admin)
        setup.assertServes("4 for a".padEnd(3000), admin)
    }

    @Test
    fun a203OfAnotherContextValidatesNothing() = runTest {
        val setup = setup { it.withOptions { etag(byteArrayOf(1)).maxAge(10) } }
        setup.assertAsks("1 for a", admin)
        delay(11.seconds)

        // The guest's representation has the same ETag, but the stored body is the admin's.
        setup.layer.next += listOf(guest, guest)
        setup.assertAsks("3 for g", admin)

        // The admin's is still there, to be validated by the admin.
        setup.assertAsks("1 for a", admin)
        setup.assertServes("1 for a", admin)
    }

    /**
     * Message security may send requests itself while it protects one, as EDHOC sends message_3 ahead (RFC 9668 §3.2.2 step
     * 3.1). They say nothing about the scope of that one.
     */
    @Test
    fun aRequestSentWhileProtectingDoesNotCount() = runTest {
        val setup = setup()
        val another = setup.fixture.client(CoapClientConfig { responseCache = ResponseCacheConfig() })
        val plain = setup.fixture.client()
        val other = setup.uri.replace("/r", "/other")
        for (client in listOf(setup.client, another, plain)) {
            for (code in listOf(CoapCode.GET, CoapCode.PUT)) {
                val context = Context('a')
                setup.layer.protecting = { request ->
                    setup.layer.protecting = {}
                    if (request.options.path == "/r") {
                        // Unprotected, as message_3 is; the request it goes ahead of is not.
                        if (client === setup.client) setup.layer.next += null
                        client.request(CoapRequest.Builder(code, CoapUri.parse(other)).build())
                    }
                }

                val (body, asked) = setup.getAs(context)

                assertEquals(true, asked)
                setup.assertServes(body, context)
            }
        }
    }

    @Test
    fun aWriteOfOneContextIsAboutTheResponsesOfAll() = runTest {
        val setup = setup()
        for (context in listOf(admin, guest, null)) {
            setup.getAs(context)
            assertEquals(false, setup.getAs(context).second)
        }
        setup.layer.context = guest
        setup.client.put(setup.uri, "x".encodeToByteArray())

        for (context in listOf(admin, guest, null)) assertEquals(true, setup.getAs(context).second)
    }

    /** ADR 0008: the client acts on nothing in an error that came without message security. */
    @Test
    fun anUnverifiedAnswerChangesNothing() = runTest {
        val setup = setup()
        setup.assertAsks("1 for a", admin)

        setup.layer.next += Context(UNKNOWN, admin.scope)
        val failure = assertFailsWith<CoapException> { setup.client.get(setup.uri) { bypassesCache = true } }

        assertEquals(CoapException.Reason.UNVERIFIED_RESPONSE, failure.reason)
        setup.assertServes("1 for a", admin)
    }

    private companion object {
        /** A role the server has no context for. */
        const val UNKNOWN = 'x'
    }
}
