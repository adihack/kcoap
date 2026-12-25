package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.QBlockClientConfig
import dev.kcoap.coap.client.QBlockMode
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.security.SecurityIdentity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.AmplificationPolicy
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeoutOrNull

/**
 * A client with a response cache answers no differently than one without could have been answered: random requests, writes,
 * notifications and changes of the security context, over a slow network that loses and repeats datagrams, and after
 * every GET the question whether the server had that state for that context not longer ago than the Max-Age allows, and not
 * before anything the client knows of: its own writes and the notifications it got.
 */
class ResponseCacheRandomTest {
    /** One state of a resource, current from [since] on until the next. */
    private class State(val since: Duration)

    /** A resource whose body names the version of its state and the role that asked for it. */
    private class Subject(
        val fixture: StackFixture,
        name: String,
        val random: Random,
        /** The Max-Age of its responses, or null for the default. */
        val maxAge: Int?,
        val hasEtag: Boolean,
        val size: Int,
    ) : ObservableResource(name) {
        override val access: AccessPolicy get() = AccessPolicy.Public
        val states = mutableListOf(State(Duration.ZERO))

        /** The latest state that the client under test must know of. */
        var known = 0

        fun change() {
            states += State(fixture.now)
        }

        /** Whether [version] was current at some moment from [from] to [to]. */
        fun wasCurrent(version: Int, from: Duration, to: Duration): Boolean =
            states[version].since <= to && (version == states.lastIndex || states[version + 1].since >= from)

        private suspend fun dawdle() {
            if (random.nextInt(4) == 0) delay(random.nextInt(3000).milliseconds)
        }

        override suspend fun handleGet(context: RequestContext): CoapResponse {
            dawdle()
            val version = states.lastIndex
            val role = (context.securityIdentity as Role?)?.name ?: '-'
            dawdle()
            return CoapResponse.content("$version $role ".padEnd(size, '.')).withOptions {
                maxAge?.let { maxAge(it.toLong()) }
                if (hasEtag) etag(byteArrayOf(version.toByte()))
            }
        }

        override suspend fun handlePut(context: RequestContext): CoapResponse {
            dawdle()
            change()
            val version = states.lastIndex
            dawdle()
            return CoapResponse.changed().withOptions { etag(byteArrayOf(version.toByte())) }
        }
    }

    private data class Role(val name: Char) : SecurityIdentity {
        override val description: String get() = "role $name"
    }

    private class Context(val role: Char) {
        val scope = CacheScope()
    }

    /** Marks requests with the role of [current]; "-" sends them unprotected. */
    private class ClientLayer(
        private val fixture: StackFixture,
        private val contexts: List<Context>,
        private val random: Random,
    ) : ClientMessageSecurity {
        private val history = mutableListOf(Duration.ZERO to contexts.first())
        private val current get() = history.last().second

        fun switch() {
            history += fixture.now to contexts.random(random)
        }

        /** The roles in use from [from] to [to]. */
        fun roles(from: Duration, to: Duration): Set<Char> =
            history.filterIndexed { index, (since, _) -> since <= to && (index == history.lastIndex || history[index + 1].first >= from) }
                .map { it.second.role }.toSet()

        private fun scopeOf(context: Context) = if (context.role == '-') CacheScope.Unprotected else context.scope

        override suspend fun cacheScope(request: CoapMessage, peer: Endpoint): CacheScope? = scopeOf(current)

        override suspend fun protectRequest(
            request: CoapMessage,
            peer: Endpoint,
            maxMessageSize: Int,
        ): ProtectedRequest? {
            // As when it waits for a key store or another request, so that the context may have changed since the lookup.
            if (random.nextInt(4) == 0) delay(random.nextInt(2000).milliseconds)
            val used = current
            if (used.role == '-') return null
            return object : SimpleProtected {
                override val message = request.toBuilder().options { oscore(byteArrayOf(used.role.code.toByte())) }.build()
                override val cacheScope: CacheScope? get() = scopeOf(used)

                override suspend fun unprotectResponse(response: CoapMessage) =
                    ResponseVerification.Verified(response.toBuilder().options { remove(CoapOptions.OSCORE.number) }.build())
            }
        }
    }

    private object ServerLayer : ServerMessageSecurity {
        override suspend fun unprotectRequest(request: CoapMessage, peer: Endpoint): UnprotectedRequest? {
            val role = request.options.oscore ?: return null
            return object : SimpleUnprotected {
                override val message = request.toBuilder().options { remove(CoapOptions.OSCORE.number) }.build()
                override val identity: SecurityIdentity = Role(role.single().toInt().toChar())

                override suspend fun protectResponse(response: CoapMessage) =
                    response.toBuilder().options { oscore(ByteArray(0)) }.build()
            }
        }
    }

    /** What happened, so that a run that checked nothing fails. */
    private class Tally {
        var gets = 0
        var hits = 0
        var validated = 0
        var notified = 0
        var failed = 0
        var qBlocks = 0

        override fun toString() =
            "$gets GETs, $hits without a message, $validated 2.03, $notified notifications, $qBlocks Q-Block2 blocks, $failed failures"
    }

    private suspend fun TestScope.run(seed: Int, tally: Tally) {
        val random = Random(seed)
        val fixture = StackFixture(this, seed)
        val subjects = listOf(
            Subject(fixture, "short", random, maxAge = 3, hasEtag = true, size = 0),
            Subject(fixture, "long", random, maxAge = 40, hasEtag = true, size = 0),
            Subject(fixture, "untagged", random, maxAge = 20, hasEtag = false, size = 0),
            Subject(fixture, "large", random, maxAge = null, hasEtag = true, size = if (seed % 2 == 0) 13_000 else 2500),
        )
        val hasQBlock = seed % 2 == 0
        val serverConfig = CoapServerConfig(
            security = ServerLayer,
            amplification = AmplificationPolicy.OFF,
            qBlock = QBlockServerConfig(isEnabled = hasQBlock, withMessageSecurity = true),
        )
        val server = fixture.server(serverConfig) { subjects.forEach { add(it) } }
        val layer = ClientLayer(fixture, listOf(Context('a'), Context('b'), Context('b'), Context('-')), random)
        val client = fixture.client(
            CoapClientConfig {
                security = layer
                responseCache = ResponseCacheConfig(maxEntries = if (seed % 3 == 0) 3 else 100)
                if (hasQBlock) qBlock = QBlockClientConfig(QBlockMode.ASSUME_SUPPORTED, withMessageSecurity = true)
            },
        )
        val stranger = fixture.client()
        fixture.network.conditions =
            LinkConditions(lossRate = 0.05, duplicationRate = 0.05, latency = 20.milliseconds, jitter = 200.milliseconds)
        val subjectsByName = subjects.associateBy { it.name }
        val run = Run(fixture, fixture.uri(server), client, layer, tally)

        val observers = listOf("long", "large").map { name ->
            launch { withTimeoutOrNull(RUN) { run.observe(subjectsByName.getValue(name)) } }
        }
        List(WORKERS) { worker ->
            launch {
                val own = Random(seed * 100 + worker)
                while (fixture.now < RUN) {
                    delay(own.nextInt(2000).milliseconds)
                    val subject = subjects.random(own)
                    when (own.nextInt(20)) {
                        in 0..13 -> run.get(subject, bypasses = own.nextInt(10) == 0)
                        14, 15 -> run.put(subject)
                        16 -> run.quietly { stranger.put("${run.base}/${subject.name}") }
                        17 -> subject.change().also { subject.notifyObservers() }
                        18 -> layer.switch()
                        else -> if (own.nextInt(5) == 0) run.clear()
                    }
                }
            }
        }.joinAll()
        observers.joinAll()

        assertEquals(0, checkNotNull(client.caching).store.sizes().fills, "seed $seed: a fill for every request that is over")
        tally.validated += fixture.sentBy(server.endpoint).count { it.code == CoapCode.VALID }
        tally.qBlocks += fixture.sentBy(server.endpoint).count { it.options.qBlock2 != null }
    }

    private class Run(
        val fixture: StackFixture,
        val base: String,
        val client: CoapClient,
        val layer: ClientLayer,
        val tally: Tally,
    ) {
        private var clearedAt = Duration.ZERO

        /** Runs [block], which the network may fail. */
        suspend fun <T> quietly(block: suspend () -> T): T? = try {
            block()
        } catch (_: CoapException) {
            tally.failed++
            null
        }

        suspend fun get(subject: Subject, bypasses: Boolean = false) {
            val from = fixture.now
            val known = subject.known
            val cleared = clearedAt
            val messages = fixture.traffic.size
            val response = quietly { client.get("$base/${subject.name}") { bypassesCache = bypasses } } ?: return
            val to = fixture.now
            assertEquals(CoapCode.CONTENT, response.code)

            val (text, role) = response.payloadAsText().split(' ')
            val version = text.toInt()
            // A response from the cache says how much of its Max-Age is left, so how old it may be.
            val given = subject.maxAge ?: 60
            val age = (given - response.options.maxAge).seconds
            val since = if (bypasses) from else maxOf(from - age, cleared)
            val context = "${subject.name} from $from to $to: $response"
            assertTrue(age in Duration.ZERO..given.seconds, context)
            assertTrue(subject.wasCurrent(version, since, to), "version $version was not current since $since, $context")
            assertTrue(version >= known, "the client knew of version $known, $context")
            assertTrue(role.single() in layer.roles(from, to), "for another context, $context")

            tally.gets++
            if (messages == fixture.traffic.size && from == to) tally.hits++
        }

        suspend fun put(subject: Subject) {
            val before = subject.states.lastIndex
            quietly { client.put("$base/${subject.name}") } ?: return
            // Whatever it found, a GET from now on must see this write, which made at least the next state.
            subject.known = maxOf(subject.known, before + 1)
        }

        suspend fun observe(subject: Subject): Nothing {
            while (true) {
                quietly {
                    client.observe("$base/${subject.name}").collect { notification ->
                        val version = notification.payloadAsText().substringBefore(' ').toInt()
                        subject.known = maxOf(subject.known, version)
                        tally.notified++
                        get(subject)
                    }
                    fail("the observation ended")
                }
            }
        }

        suspend fun clear() {
            client.clearCache()
            clearedAt = fixture.now
        }
    }

    @Test
    fun everyAnswerIsOneTheServerCouldHaveGivenWithinMaxAge() = runTest {
        val tally = Tally()
        for (seed in 1..SEEDS) run(seed, tally)

        assertTrue(tally.hits > tally.gets / 10 && tally.validated > SEEDS && tally.notified > SEEDS && tally.qBlocks > SEEDS, "$tally")
    }

    private companion object {
        const val SEEDS = 8
        const val WORKERS = 4

        /** How long one run lasts, on virtual time. */
        val RUN = 300.seconds
    }
}
