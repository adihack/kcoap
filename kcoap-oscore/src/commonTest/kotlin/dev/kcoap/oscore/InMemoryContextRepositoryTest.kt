package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.minutes
import kotlin.time.TestTimeSource

/**
 * [InMemoryContextRepository] as a [MutableSecurityContextRepository]: contexts held under their Recipient ID and
 * ID Context (RFC 8613 §3.3), found by 'kid' and 'kid context' (§8.2 step 2).
 */
class InMemoryContextRepositoryTest {
    private val crypto = DefaultCryptoBackend()
    private val secret = ByteArray(16) { it.toByte() }
    private val peerAddress = Endpoint.Udp("192.0.2.1", 5683)

    private suspend fun context(recipientId: Byte, idContext: ByteArray? = null, senderId: Byte = 0x70): SecurityContext =
        ephemeralContext(SecurityContextParameters(secret, byteArrayOf(senderId), byteArrayOf(recipientId), idContext = idContext), crypto)

    @Test
    fun addReplacesTheContextOfTheSameRecipientIdAndIdContext() = runTest {
        val repository: MutableSecurityContextRepository = InMemoryContextRepository()
        val first = context(0x01)
        val second = context(0x01, senderId = 0x71)
        repository.add(first)
        assertSame(first, repository.find(byteArrayOf(0x01), null))
        repository.add(second)
        assertSame(second, repository.find(byteArrayOf(0x01), null))
    }

    /** RFC 9668 §4.1.2: a writer that must not replace another's context adds only to a free pair. */
    @Test
    fun addIfAbsentNeverReplaces() = runTest {
        val repository: MutableSecurityContextRepository = InMemoryContextRepository()
        val first = context(0x01)
        assertTrue(repository.addIfAbsent(first))
        assertFalse(repository.addIfAbsent(context(0x01, senderId = 0x71)))
        assertSame(first, repository.find(byteArrayOf(0x01), null))
        assertTrue(repository.addIfAbsent(context(0x01, idContext = byteArrayOf(0x37))), "another ID Context is another pair")
    }

    @Test
    fun removeDropsThatContext() = runTest {
        val repository: MutableSecurityContextRepository = InMemoryContextRepository()
        val removed = context(0x01)
        val kept = context(0x02)
        repository.add(removed)
        repository.add(kept)
        assertTrue(repository.remove(removed))
        assertNull(repository.find(byteArrayOf(0x01), null))
        assertSame(kept, repository.find(byteArrayOf(0x02), null))
        assertFalse(repository.remove(removed), "removed already")
        assertFalse(repository.remove(context(0x03)), "never added")
        assertSame(kept, repository.find(byteArrayOf(0x02), null), "removing an absent context changes nothing")
    }

    /**
     * A context replaced or evicted already is not the one held under its pair any more: removing it late, as an
     * expiry timer or a second revocation would, leaves the context that took its Recipient ID since.
     */
    @Test
    fun removingAReplacedContextLeavesItsSuccessor() = runTest {
        val repository: MutableSecurityContextRepository = InMemoryContextRepository()
        val old = context(0x01)
        val successor = context(0x01, senderId = 0x71)
        repository.add(old)
        repository.add(successor)
        assertFalse(repository.remove(old))
        assertSame(successor, repository.find(byteArrayOf(0x01), null))
        assertFalse(repository.remove(context(0x01, senderId = 0x71)), "the same parameters derived again are another context")
        assertSame(successor, repository.find(byteArrayOf(0x01), null))
        assertTrue(repository.remove(successor))
        assertNull(repository.find(byteArrayOf(0x01), null))
    }

    /** RFC 8613 §8.2 step 2: without 'kid context', a Recipient ID that only one context has finds it. */
    @Test
    fun aRequestWithoutKidContextFindsTheOnlyContextOfItsRecipientId() = runTest {
        val repository = InMemoryContextRepository()
        val withContext = context(0x01, idContext = byteArrayOf(0x37))
        repository.add(withContext)
        assertSame(withContext, repository.find(byteArrayOf(0x01), null))
        assertSame(withContext, repository.find(byteArrayOf(0x01), byteArrayOf(0x37)))
        assertNull(repository.find(byteArrayOf(0x01), byteArrayOf(0x38)), "another kid context")

        repository.add(context(0x01, idContext = byteArrayOf(0x38)))
        assertNull(repository.find(byteArrayOf(0x01), null), "ambiguous without kid context")
        assertEquals(byteArrayOf(0x38).toList(), repository.find(byteArrayOf(0x01), byteArrayOf(0x38))?.idContext?.toList())
    }

    private suspend fun InMemoryContextRepository.has(context: SecurityContext): Boolean =
        find(context.recipientId, context.idContext) === context

    /**
     * The request with number [sequence] of [context]'s peer to the server that holds it, which can be sent more than
     * once.
     */
    private suspend fun requestUnder(context: SecurityContext, sequence: Int = 0): CoapMessage {
        val mirrored = SecurityContextParameters(secret, context.recipientId, context.senderId, idContext = context.idContext)
        val peer = ephemeralContext(mirrored, crypto)
        repeat(sequence) { peer.takeSequenceNumber() }
        val request = CoapMessage.request(CoapCode.GET) { options { uriPath("r") } }
        return assertNotNull(OscoreClient(peer).protectRequest(request, peerAddress)).message
    }

    private suspend fun InMemoryContextRepository.receive(request: CoapMessage) =
        OscoreServer(this).unprotectRequest(request, peerAddress)

    /**
     * The index follows every change: the only context of a Recipient ID is found without 'kid context', two are
     * ambiguous.
     */
    @Test
    fun rfc8613Section3_3TheIndexFollowsEveryChange() = runTest {
        val repository = InMemoryContextRepository()
        val id = byteArrayOf(0x01)
        val a = context(0x01, idContext = byteArrayOf(0x0a))
        val b = context(0x01, idContext = byteArrayOf(0x0b))
        val emptyId = context(0x01, idContext = ByteArray(0))
        assertTrue(repository.addIfAbsent(a))
        assertSame(a, repository.find(id, null))
        repository.add(b)
        assertNull(repository.find(id, null), "two contexts of one Recipient ID")
        assertTrue(repository.remove(a))
        assertSame(b, repository.find(id, null), "one again")
        assertTrue(repository.addIfAbsent(emptyId), "an empty ID Context is another one than none")
        assertNull(repository.find(id, null))
        assertSame(emptyId, repository.find(id, ByteArray(0)))
        val none = context(0x01)
        repository.add(none)
        assertSame(none, repository.find(id, null), "a request without 'kid context' names the one without ID Context first")
        for (context in listOf(b, emptyId, none)) assertTrue(repository.remove(context))
        assertNull(repository.find(id, null))
        assertTrue(repository.addIfAbsent(a), "every pair is free again")
    }

    /** Established contexts stay within the bound, and the oldest one not used since the last round makes room. */
    @Test
    fun aFullRepositoryEvictsTheOldestContextThatWasNotUsed() = runTest {
        val repository = InMemoryContextRepository(maxEstablishedContexts = 3)
        val (first, second, third) = List(3) { context((it + 1).toByte()) }
        for (context in listOf(first, second, third)) assertTrue(repository.addIfAbsent(context))
        assertNotNull(repository.receive(requestUnder(first)))

        val fourth = context(0x04)
        assertTrue(repository.addIfAbsent(fourth))
        assertTrue(repository.has(first), "used")
        assertFalse(repository.has(second), "the oldest unused one")
        assertTrue(repository.has(third) && repository.has(fourth))

        // The mark lasts for one round: whoever stays idle goes in the next one, and all being used is no way to stay
        // for ever.
        for (context in listOf(first, third, fourth)) assertNotNull(repository.receive(requestUnder(context, sequence = 1)))
        val fifth = context(0x05)
        assertTrue(repository.addIfAbsent(fifth))
        assertEquals(1, listOf(first, third, fourth).count { !repository.has(it) }, "all used, one goes")
        assertTrue(repository.has(fifth))
        assertFalse(repository.addIfAbsent(fifth), "present")
    }

    /** A context that was used is passed over once: it goes behind the others, and is evicted when its turn comes again. */
    @Test
    fun aUsedContextIsPassedOverOnce() = runTest {
        val repository = InMemoryContextRepository(maxEstablishedContexts = 3)
        val contexts = List(6) { context((it + 1).toByte()) }
        for (context in contexts.take(3)) repository.addIfAbsent(context)
        assertNotNull(repository.receive(requestUnder(contexts[0])))

        val evicted = contexts.drop(3).map { newcomer ->
            val before = contexts.filter { repository.has(it) }
            assertTrue(repository.addIfAbsent(newcomer))
            before.single { !repository.has(it) }
        }

        assertEquals(listOf(contexts[1], contexts[2], contexts[0]), evicted)
    }

    /** When every context is observed or was used, the oldest without an observation goes: being used keeps none for good. */
    @Test
    fun amongUsedAndObservedContextsTheOldestUsedOneIsEvicted() = runTest {
        val repository = InMemoryContextRepository(maxEstablishedContexts = 4)
        val contexts = List(4) { context((it + 1).toByte()) }
        val requests = contexts.map { context ->
            assertTrue(repository.addIfAbsent(context))
            assertNotNull(repository.receive(requestUnder(context)))
        }
        requests[0].onObservationAdded()
        requests[2].onObservationAdded()

        assertTrue(repository.addIfAbsent(context(0x10)))

        assertEquals(listOf(true, false, true, true), contexts.map { repository.has(it) })
    }

    /**
     * RFC 8613 §6.1: the 'kid' travels in the clear. Neither a lookup nor a replay or a forgery under it keeps a
     * context.
     */
    @Test
    fun lookupsReplaysAndForgeriesAreNoUse() = runTest {
        val repository = InMemoryContextRepository(maxEstablishedContexts = 2)
        val idle = context(0x01)
        val other = context(0x02)
        repository.addIfAbsent(idle)
        repository.addIfAbsent(other)
        val recorded = requestUnder(idle)
        val unseen = OscoreOptionValue(partialIv = byteArrayOf(9), kid = idle.recipientId).encode()
        val forged = recorded.toBuilder().apply { payload = ByteArray(20) }.options { oscore(unseen) }.build()
        assertNotNull(repository.receive(recorded))
        assertTrue(idle.isUsed, "the first time it is a use")
        idle.isUsed = false

        repeat(3) {
            assertSame(idle, repository.find(byteArrayOf(0x01), null))
            assertFailsWith<MessageSecurityException>("replayed") { repository.receive(recorded) }
            assertFailsWith<MessageSecurityException>("forged") { repository.receive(forged) }
        }

        assertFalse(idle.isUsed)
        assertTrue(repository.addIfAbsent(context(0x03)))
        assertFalse(repository.has(idle))
    }

    /**
     * RFC 8613 Appendix B.1.2: a recorded request makes a restarted server challenge its sender, which is no use
     * either.
     */
    @Test
    fun aFreshnessChallengeIsNoUse() = runTest {
        val restored = restoredContext(SecurityContextParameters(secret, byteArrayOf(0x70), byteArrayOf(0x01)), crypto)
        val repository = InMemoryContextRepository().apply { add(restored) }
        assertNotNull(assertNotNull(repository.receive(requestUnder(restored))).challenge)
        assertFalse(restored.isUsed)
    }

    /**
     * What the application put in is configuration: no handshake takes it out, and it takes no room from handshakes.
     */
    @Test
    fun provisionedContextsAreNeitherEvictedNorCounted() = runTest {
        val repository = InMemoryContextRepository(maxEstablishedContexts = 1)
        val provisioned = List(3) { context((0x10 + it).toByte()) }
        provisioned.forEach { repository.add(it) }
        val first = context(0x01)
        val second = context(0x02)
        assertTrue(repository.addIfAbsent(first))
        assertTrue(repository.addIfAbsent(second))
        assertFalse(repository.has(first), "an established one is evicted")
        assertTrue(provisioned.all { repository.has(it) })

        repository.add(second)
        assertTrue(repository.addIfAbsent(context(0x03)))
        assertTrue(repository.addIfAbsent(context(0x04)))
        assertTrue(repository.has(second), "added again by the application, it is provisioned")
    }

    /**
     * RFC 7641 §1.2: a client that observes may be silent for as long as the state does not change. Evicting its
     * context would end the observation without a word, so the newcomer is refused instead.
     */
    @Test
    fun contextsWithAnObservationAreNeverEvicted() = runTest {
        val repository = InMemoryContextRepository(maxEstablishedContexts = 2)
        val observed = List(2) { context((it + 1).toByte()) }
        val registrations = observed.map { context ->
            assertTrue(repository.addIfAbsent(context))
            assertNotNull(repository.receive(requestUnder(context)))
        }
        registrations.forEach { it.onObservationAdded() }
        registrations.first().onObservationAdded()
        assertTrue(observed.all { it.isObserved })

        repeat(2) { assertFalse(repository.addIfAbsent(context(0x03)), "every context is observed") }
        assertTrue(observed.all { repository.has(it) })

        registrations.first().onObservationRemoved()
        assertFalse(repository.addIfAbsent(context(0x03)), "one of its two observations is left")
        registrations.last().onObservationRemoved()
        assertFalse(observed.last().isObserved)
        assertTrue(repository.addIfAbsent(context(0x03)))
        assertFalse(repository.has(observed.last()))
        assertTrue(repository.has(observed.first()))
    }

    /** The lifetime is absolute, for established contexts only, and what expired makes room first. */
    @Test
    fun anEstablishedContextExpires() = runTest {
        val time = TestTimeSource()
        val repository = InMemoryContextRepository(maxEstablishedContexts = 2, establishedLifetime = 1.hours, timeSource = time)
        val provisioned = context(0x10)
        val first = context(0x01, idContext = byteArrayOf(0x37))
        repository.add(provisioned)
        assertTrue(repository.addIfAbsent(first))
        time += 59.minutes
        assertNotNull(repository.receive(requestUnder(first)), "used, which does not extend it")
        val second = context(0x02)
        assertTrue(repository.addIfAbsent(second))
        time += 1.minutes

        assertTrue(repository.addIfAbsent(context(0x03)), "in the place of the expired one")
        assertTrue(repository.has(second), "older than nobody else, but not expired")
        assertNull(repository.find(first.recipientId, null))
        assertFalse(repository.remove(first), "gone already")

        time += 59.minutes
        assertNull(repository.find(second.recipientId, second.idContext))
        assertTrue(repository.addIfAbsent(context(0x02, senderId = 0x71)), "its pair is free")
        assertTrue(repository.has(provisioned))
    }

    /** An expired context does not make the live one of its Recipient ID ambiguous (RFC 8613 §8.2 step 2). */
    @Test
    fun anExpiredContextDoesNotCountForItsRecipientId() = runTest {
        val time = TestTimeSource()
        val repository = InMemoryContextRepository(maxEstablishedContexts = 5, establishedLifetime = 1.hours, timeSource = time)
        repository.addIfAbsent(context(0x01, idContext = byteArrayOf(0x37)))
        time += 30.minutes
        val live = context(0x01, idContext = byteArrayOf(0x38))
        repository.addIfAbsent(live)
        assertNull(repository.find(byteArrayOf(0x01), null))
        time += 30.minutes
        assertSame(live, repository.find(byteArrayOf(0x01), null))
        time += 30.minutes
        assertNull(repository.find(byteArrayOf(0x01), null))
    }

    @Test
    fun boundAndLifetimeMustBePositive() {
        assertFailsWith<IllegalArgumentException> { InMemoryContextRepository(0) }
        assertFailsWith<IllegalArgumentException> { InMemoryContextRepository(1, Duration.ZERO) }
        assertEquals(20_000, InMemoryContextRepository.DEFAULT_MAX_ESTABLISHED_CONTEXTS)
    }
}
