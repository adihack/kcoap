package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.Stress
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * The invariant OSCORE stands on, under real threads: one [SecurityContext] is shared by everything an endpoint
 * does with a peer, as a client and as a server, and no nonce is ever used twice with one key (RFC 8613 §7.2,
 * §D.4). [NonceRecorder] watches the cipher. Each request that arrives several times at once is accepted once (§7.4).
 */
@OptIn(ExperimentalAtomicApi::class)
class NonceStressTest {
    private val recorder = NonceRecorder(DefaultCryptoBackend())
    private val secret = ByteArray(16) { (it * 3).toByte() }
    private val peer = Endpoint.Udp("192.0.2.1", 5683)

    private val left = SecurityContextParameters(secret, senderId = byteArrayOf(1), recipientId = byteArrayOf(2))
    private val right = SecurityContextParameters(secret, senderId = byteArrayOf(2), recipientId = byteArrayOf(1))

    /** Both ends of one pair of contexts, each a client and a server of the other. */
    private class End(val client: OscoreClient, val server: OscoreServer)

    private suspend fun end(context: SecurityContext) =
        End(OscoreClient(context), OscoreServer(InMemoryContextRepository().apply { add(context) }))

    private fun request(observe: Boolean) = CoapMessage.request(CoapCode.GET) {
        options {
            uriPath("temperature")
            if (observe) observe(0)
        }
    }

    /**
     * In every round both ends protect a batch of requests at the same time, then every request arrives three times at
     * once, among all the others, and every registration is answered with several notifications at once. A batch is
     * smaller than the replay window, so whatever the threads do, no request falls out of it before it arrives.
     */
    @Test
    fun rfc8613Section7_2NoNonceIsUsedTwiceByEndpointsThatAreClientAndServer() = runTest {
        val ends = listOf(
            end(SecurityContext.derive(left, recorder, EphemeralSequenceNumberStore(), persistInterval = 3)),
            end(SecurityContext.derive(right, recorder, EphemeralSequenceNumberStore(), persistInterval = 1)),
        )
        val encryptions = AtomicInt(0)
        Stress.run(iterations = 25, parallelism = 1) {
            val requests = Stress.race(
                *Array(BATCH) { index ->
                    suspend {
                        encryptions.addAndFetch(1)
                        assertNotNull(ends[index % 2].client.protectRequest(request(observe = index % 5 == 0), peer))
                    }
                },
            ).map { it.getOrThrow() }

            val arrivals = Stress.race(
                *Array(COPIES * BATCH) { copy ->
                    val index = copy % BATCH
                    suspend { ends[1 - index % 2].server.unprotectRequest(requests[index].message, peer) }
                },
            )
            val accepted = List(BATCH) { index ->
                val copies = List(COPIES) { arrivals[index + it * BATCH] }
                copies.mapNotNull { it.exceptionOrNull() }.forEach { assertIs<MessageSecurityException>(it) }
                val once = copies.mapNotNull { it.getOrNull() }
                assertEquals(1, once.size, "copies accepted of request $index in round $iteration")
                once.single()
            }

            Stress.race(
                *Array(BATCH) { index ->
                    suspend {
                        if (index % 5 == 0) notifyAtOnce(accepted[index]) else answer(accepted[index], requests[index])
                    }
                },
            ).forEach { encryptions.addAndFetch(it.getOrThrow()) }
        }
        recorder.assertNoNonceUsedTwice(encryptions.load())
    }

    private suspend fun answer(request: UnprotectedRequest, exchange: ProtectedRequest): Int {
        val response = request.protectResponse(
            CoapMessage.response(request.message, CoapCode.CONTENT) { payload("21") },
        )
        assertEquals("21", exchange.verified(response).payload.decodeToString())
        return 1
    }

    /** One of the notifications may take the request's nonce, whichever comes first; the others need their own. */
    private suspend fun notifyAtOnce(registration: UnprotectedRequest): Int {
        val notifications = Stress.race(
            *Array(NOTIFICATIONS) { index ->
                suspend {
                    registration.protectResponse(
                        CoapMessage.response(registration.message, CoapCode.CONTENT) {
                            options { observe(index.toLong()) }
                            payload("$index")
                        },
                    )
                }
            },
        ).map { it.getOrThrow() }
        val partialIvs = notifications.map { OscoreOptionValue.decode(assertNotNull(it.options.oscore)).partialIv }
        assertEquals(1, partialIvs.count { it == null }, "notifications with the nonce of the request")
        return NOTIFICATIONS
    }

    /**
     * Appendix B.1.1: an endpoint that stops at any moment, with requests under way, and starts again from its store
     * goes on with numbers it never used. The store is slow, so that the end often comes while a block is reserved.
     */
    @Test
    fun rfc8613AppendixB1_1NoNonceIsUsedTwiceAcrossRestarts() = runTest {
        val durable = EphemeralSequenceNumberStore()
        val store = object : SequenceNumberStore {
            override suspend fun load(contextName: String): Long? = durable.load(contextName)

            override suspend fun store(contextName: String, limit: Long) {
                yield()
                durable.store(contextName, limit)
                yield()
            }
        }
        val sent = AtomicInt(0)
        // One after the other: at most one live context per store and name, as the contract of derive demands.
        Stress.run(iterations = 40, parallelism = 1) {
            val context = SecurityContext.derive(left, recorder, store, persistInterval = 1L + iteration % 4)
            val client = OscoreClient(context)
            val enough = AtomicInt(0)
            val senders = List(8) {
                launch {
                    while (true) {
                        client.protectRequest(request(observe = false), peer)
                        sent.addAndFetch(1)
                        enough.addAndFetch(1)
                        yield()
                    }
                }
            }
            while (enough.load() < iteration + 1) yield()
            senders.map { async { it.cancelAndJoin() } }.awaitAll()
        }
        assertTrue(sent.load() >= 40)
        recorder.assertNoNonceUsedTwice()
    }

    /**
     * Appendix B.1.2 with threads: a restarted server challenges every request that comes before the first proof, with
     * a Partial IV of its own each time, since a challenged request may be a replay; and of several requests that
     * return the Echo value at the same time, each is processed once at most.
     */
    @Test
    fun rfc8613AppendixB1_2ChallengesInParallelNeverShareANonce() = runTest {
        Stress.run(iterations = 60) {
            val client = ephemeralContext(left, DefaultCryptoBackend())
            val server = end(restoredContext(right, DefaultCryptoBackend())).server
            val exchange = assertNotNull(OscoreClient(client).protectRequest(request(observe = false), peer))
            val challenges = Stress.race(
                *Array(COPIES) {
                    suspend {
                        val received = assertNotNull(server.unprotectRequest(exchange.message, peer))
                        received.protectResponse(assertNotNull(received.challenge, "a challenge before the proof"))
                    }
                },
            ).map { it.getOrThrow() }
            val partialIvs = challenges.map {
                OscoreOptionValue.decode(assertNotNull(it.options.oscore)).partialIv?.toList()
            }
            assertEquals(COPIES, partialIvs.filterNotNull().toSet().size, "Partial IVs of the challenges")

            val echo = assertNotNull(exchange.verified(challenges.first()).options.echo)
            val proofs = List(COPIES) {
                val proof = CoapMessage.request(CoapCode.GET) { options { echo(echo) } }
                assertNotNull(OscoreClient(client).protectRequest(proof, peer)).message
            }
            val outcomes = Stress.race(
                *Array(2 * COPIES) { suspend { server.unprotectRequest(proofs[it % COPIES], peer) } },
            )
            val accepted = outcomes.map { it.isSuccess && assertNotNull(it.getOrThrow()).challenge == null }
            for (proof in 0 until COPIES) {
                assertFalse(accepted[proof] && accepted[proof + COPIES], "proof $proof was accepted twice")
            }
            assertTrue(accepted.any { it }, "one proof is accepted")
        }
    }

    private companion object {
        const val BATCH = 24
        const val COPIES = 3
        const val NOTIFICATIONS = 4
    }
}
