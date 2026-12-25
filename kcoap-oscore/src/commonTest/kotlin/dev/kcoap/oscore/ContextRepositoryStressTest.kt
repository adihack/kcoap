package dev.kcoap.oscore

import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.testkit.Stress
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * [InMemoryContextRepository] as a server uses it: handshakes add contexts, requests look them up, and the
 * application revokes them, all on different threads.
 */
class ContextRepositoryStressTest {
    private val crypto = DefaultCryptoBackend()

    private suspend fun context(recipientId: Int, secret: Int = 0): SecurityContext {
        val parameters = SecurityContextParameters(
            ByteArray(16) { secret.toByte() }, byteArrayOf(0x70, 0x70), byteArrayOf(recipientId.toByte()),
        )
        return ephemeralContext(parameters, crypto)
    }

    /** RFC 9668 §4.1.2: of those that add under one pair at the same time, one wins, and it is the one found. */
    @Test
    fun ofContextsAddedForOnePairAtOnceOneWins() = runTest {
        val repository = InMemoryContextRepository()
        Stress.run(iterations = 50) {
            val rivals = List(4) { context(iteration, secret = it) }
            val added = Stress.race(*Array(rivals.size) { suspend { repository.addIfAbsent(rivals[it]) } })
                .map { it.getOrThrow() }
            assertEquals(1, added.count { it }, "winners for pair $iteration")
            val winner = rivals[added.indexOf(true)]
            assertSame(winner, repository.find(byteArrayOf(iteration.toByte()), null))

            // A loser that cleans up behind itself, and the winner removed by several at once.
            val removals = Array(2 * rivals.size) { suspend { repository.remove(rivals[it % rivals.size]) } }
            val removed = Stress.race(*removals).map { it.getOrThrow() }
            assertEquals(1, removed.count { it }, "removals of pair $iteration")
            assertNull(repository.find(byteArrayOf(iteration.toByte()), null))
        }
    }

    /**
     * The bound holds while contexts come, go and are used on several threads, a context with an observation is never
     * evicted, and a lookup never returns the context of another peer.
     */
    @Test
    fun theBoundHoldsAndObservedContextsStay() = runTest {
        val repository = InMemoryContextRepository(maxEstablishedContexts = 8)
        val observed = List(4) { context(it) }
        for (context in observed) {
            context.observationAdded()
            assertTrue(repository.addIfAbsent(context))
        }
        val provisioned = context(0x7f)
        repository.add(provisioned)
        Stress.run(iterations = 400, parallelism = 8) {
            val id = 0x10 + iteration % 40
            val context = context(id, secret = iteration)
            Stress.race(
                { if (!repository.addIfAbsent(context)) context.isUsed = true },
                {
                    val found = repository.find(byteArrayOf(id.toByte()), null)
                    if (found != null) assertEquals(id.toByte(), found.recipientId.single())
                },
                { if (iteration % 3 == 0) repository.remove(context) },
                { assertSame(observed[iteration % 4], repository.find(byteArrayOf((iteration % 4).toByte()), null)) },
            ).forEach { it.getOrThrow() }
        }
        val left = (0x10 until 0x38).count { repository.find(byteArrayOf(it.toByte()), null) != null }
        assertTrue(left <= 4, "$left contexts besides the 4 with an observation")
        assertSame(provisioned, repository.find(byteArrayOf(0x7f), null), "a provisioned context is never evicted")

        // The bound counts right: with four places left, four of eight newcomers with an observation find one.
        val newcomers = List(8) { context(0x40 + it).apply { observationAdded() } }
        val added = Stress.race(*Array(newcomers.size) { suspend { repository.addIfAbsent(newcomers[it]) } })
            .map { it.getOrThrow() }
        assertEquals(4, added.count { it })
        assertFalse(repository.addIfAbsent(context(0x50)), "every established context has an observation")
    }
}
