package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.EndpointResolver
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.oscore.EphemeralSequenceNumberStore
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.MutableSecurityContextRepository
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.oscore.SecurityContextParameters
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

/**
 * `PeerSecurity.install(client, server, security)` resolves the server with the client's resolver and reports its
 * failures as the client's requests do (the `EndpointResolver` contract): a lookup that fails at runtime is a
 * `CoapException` with `UNRESOLVED_HOST` and the failure as cause, which `@Throws` lists for Swift, whatever the
 * resolver threw.
 */
class PeerSecurityInstallTest {
    private val server = CoapUri.parse("coap://edhoc.example")
    private val protection = object : ClientMessageSecurity {
        override suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean) = true
        override suspend fun protectRequest(request: CoapMessage, peer: Endpoint, maxMessageSize: Int) = null
    }

    private suspend fun client(scope: CoroutineScope, security: PeerSecurity, resolver: EndpointResolver): CoapClient =
        CoapClient(InMemoryNetwork(scope, Random(5)).attach(), scope, CoapClientConfig {
            this.security = security
            this.resolver = resolver
        })

    /** A platform's DNS exception, here an `IllegalStateException`, is a lookup that failed at runtime. */
    @Test
    fun aResolverThatFailsAtRuntimeIsUnresolvedHostWithItsCause() = runTest {
        val dnsFailure = IllegalStateException("Network is unreachable")
        val security = PeerSecurity()
        val client = client(backgroundScope, security, EndpointResolver { throw dnsFailure })

        val error = assertFailsWith<CoapException> { security.install(client, server, protection) }
        assertEquals(CoapException.Reason.UNRESOLVED_HOST, error.reason)
        assertSame(dnsFailure, error.cause)
        assertTrue("edhoc.example" in error.message.orEmpty(), error.message)
        client.close()
    }

    /**
     * A lookup that times out in the resolver's own `withTimeout` is a failed lookup, not a cancellation: the
     * caller is still active, and a `CancellationException` would end a coroutine launched for the install
     * without a word.
     */
    @Test
    fun aResolverThatTimesOutOnItsOwnIsUnresolvedHost() = runTest {
        val security = PeerSecurity()
        val client = client(backgroundScope, security, EndpointResolver { withTimeout(1.milliseconds) { awaitCancellation() } })

        val error = assertFailsWith<CoapException> { security.install(client, server, protection) }
        assertEquals(CoapException.Reason.UNRESOLVED_HOST, error.reason)
        assertIs<TimeoutCancellationException>(error.cause)
        client.close()
    }

    /** The caller's own cancellation during the lookup stays a cancellation. */
    @Test
    fun theCallersCancellationDuringTheLookupPassesUnchanged() = runTest {
        val security = PeerSecurity()
        val client = client(backgroundScope, security, EndpointResolver { awaitCancellation() })
        var failure: Throwable? = null

        val install = launch {
            try {
                security.install(client, server, protection)
            } catch (e: Throwable) {
                failure = e
                throw e
            }
        }
        runCurrent()
        install.cancelAndJoin()
        assertIs<CancellationException>(failure, "not a CoapException")
        client.close()
    }

    /** A repository of the application's, such as one in a database, that fails from its [failsAt]th change on. */
    private class FailingRepository(
        private val storage: MutableSecurityContextRepository = InMemoryContextRepository(),
    ) : MutableSecurityContextRepository by storage {
        var failsAt = Int.MAX_VALUE

        private fun change() = check(--failsAt > 0) { "The database is gone" }

        override suspend fun addIfAbsent(context: SecurityContext): Boolean {
            change()
            return storage.addIfAbsent(context)
        }

        override suspend fun remove(context: SecurityContext): Boolean {
            change()
            return storage.remove(context)
        }
    }

    /**
     * What `install` says about a repository that fails: the protection before stays when the new context cannot be
     * added, and the new one is installed when only what comes after that fails.
     */
    @Test
    fun aRepositoryThatFailsLeavesTheProtectionThatInstallNames() = runTest {
        val crypto = DefaultCryptoBackend()
        val peer = Endpoint.Udp("192.0.2.1", 5683)
        val request = CoapMessage.request(CoapCode.GET) { options { uriPath("lights") } }
        suspend fun protection(recipientId: Int, secret: Int): OscoreClient {
            val masterSecret = ByteArray(16) { secret.toByte() }
            val parameters = SecurityContextParameters(masterSecret, byteArrayOf(9), byteArrayOf(recipientId.toByte()))
            return OscoreClient(SecurityContext.derive(parameters, crypto, EphemeralSequenceNumberStore()))
        }
        // The Recipient ID of the new context, the change that fails, and whether the new protection is there then.
        val cases = listOf(
            Triple(2, 1, false), // adding the new context
            Triple(2, 2, true), // taking the old one out
            Triple(1, 1, false), // after a key update, which keeps the Recipient ID: adding the new one
            Triple(1, 2, true), // taking the old one out
            Triple(1, 3, true), // adding the new one in its place
        )
        for ((recipientId, failsAt, isInstalled) in cases) {
            val repository = FailingRepository()
            val security = PeerSecurity(contexts = ClientContexts(repository))
            val old = protection(recipientId = 1, secret = 1)
            val new = protection(recipientId, secret = 2)
            security.install(peer, old)
            repository.failsAt = failsAt
            assertFailsWith<IllegalStateException>("$recipientId, $failsAt") { security.install(peer, new) }
            val expected = if (isInstalled) new else old
            assertSame(expected.cacheScope(request, peer), security.cacheScope(request, peer), "$recipientId, $failsAt")
        }
    }
}
