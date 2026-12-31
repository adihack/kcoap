package dev.kcoap.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.common.readUnsigned
import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.HashAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds

/**
 * RFC 8613 Appendix B.1.1: every Sender Sequence Number is durable in the [SequenceNumberStore] before
 * its nonce is used, and a failed or cancelled write never lets a restarted context use a number twice.
 */
class SequenceNumberPersistenceTest {
    private val crypto = DefaultCryptoBackend()
    private val secret = ByteArray(16) { (it + 1).toByte() }
    private val parameters = SecurityContextParameters(secret, byteArrayOf(1), byteArrayOf(2))
    private val peer = Endpoint.Udp("192.0.2.1", 5683)

    private class StorageFullException : Exception("disk full")

    /** A store whose writes fail on demand, before or after the value became durable. */
    private class FlakyStore : SequenceNumberStore {
        enum class Failure { BEFORE_WRITE, AFTER_WRITE }

        val durable = mutableMapOf<String, Long>()
        val writes = mutableListOf<Long>()
        var failNext: Failure? = null
        var failAlways = false
        var failLoad = false

        override suspend fun load(contextName: String): Long? {
            if (failLoad) throw StorageFullException()
            return durable[contextName]
        }

        override suspend fun store(contextName: String, limit: Long) {
            writes += limit
            val failure = failNext.also { failNext = null } ?: if (failAlways) Failure.BEFORE_WRITE else null
            if (failure == Failure.BEFORE_WRITE) throw StorageFullException()
            durable[contextName] = limit
            if (failure == Failure.AFTER_WRITE) throw StorageFullException()
        }
    }

    /** A store whose next write suspends until it is cancelled, without becoming durable. */
    private class StuckStore : SequenceNumberStore {
        val durable = mutableMapOf<String, Long>()
        var stuck: CompletableDeferred<Unit>? = null
        val entered = CompletableDeferred<Unit>()

        override suspend fun load(contextName: String): Long? = durable[contextName]

        override suspend fun store(contextName: String, limit: Long) {
            stuck?.let {
                entered.complete(Unit)
                it.await()
            }
            durable[contextName] = limit
        }
    }

    private suspend fun SecurityContext.take(count: Int): List<Long> = List(count) { takeSequenceNumber() }

    /** A restart from what [store] holds: the next numbers must all be new. */
    private suspend fun assertRestartReusesNothing(store: SequenceNumberStore, handedOut: List<Long>, label: String) {
        val restarted = SecurityContext.derive(parameters, crypto, store, persistInterval = 5)
        val next = restarted.take(20)
        assertTrue(next.none { it in handedOut }, "$label: restarted at ${next.first()} after handing out $handedOut")
    }

    @Test
    fun everyPartialIvIsDurableBeforeItsNonceIsUsed() = runTest {
        val events = mutableListOf<String>()
        lateinit var commonIv: ByteArray
        val store = object : SequenceNumberStore {
            private val inner = EphemeralSequenceNumberStore()
            override suspend fun load(contextName: String): Long? = inner.load(contextName)
            override suspend fun store(contextName: String, limit: Long) {
                inner.store(contextName, limit)
                events += "store $limit"
            }
        }
        // Records the Partial IV inside each nonce at the moment it is used: nonce XOR Common IV ends in it (§5.2).
        val recording = object : CryptoBackend by crypto {
            override suspend fun aead(algorithm: AeadAlgorithm, key: ByteArray): Aead {
                val inner = crypto.aead(algorithm, key)
                return object : Aead by inner {
                    override suspend fun encrypt(nonce: ByteArray, plaintext: ByteArray, associatedData: ByteArray): ByteArray {
                        val plain = ByteArray(nonce.size) { (nonce[it].toInt() xor commonIv[it].toInt()).toByte() }
                        events += "encrypt ${plain.copyOfRange(plain.size - 5, plain.size).readUnsigned()}"
                        return inner.encrypt(nonce, plaintext, associatedData)
                    }
                }
            }
        }
        val context = SecurityContext.derive(parameters, recording, store, persistInterval = 3)
        commonIv = context.commonIv
        val client = OscoreClient(context)
        repeat(7) { client.protectRequest(CoapMessage.request(CoapCode.GET) { options { uriPath("x") } }, peer) }

        assertEquals(
            listOf(
                "store 0", // derive records the new context
                "store 3", "encrypt 0", "encrypt 1", "encrypt 2",
                "store 6", "encrypt 3", "encrypt 4", "encrypt 5",
                "store 9", "encrypt 6",
            ),
            events,
        )
    }

    @Test
    fun serverPartialIvsAreDurableBeforeUse() = runTest {
        val store = FlakyStore()
        val serverParameters = SecurityContextParameters(secret, byteArrayOf(2), byteArrayOf(1))
        val server = SecurityContext.derive(
            serverParameters,
            crypto,
            store,
            persistInterval = 2,
            freshness = FreshnessPolicy.ASSUME_FRESH,
        )
        val client = ephemeralContext(parameters, crypto)
        val registration = OscoreClient(client).protectRequest(CoapMessage.request(CoapCode.GET) { options { observe(0) } }, peer)!!
        val verified = OscoreServer(InMemoryContextRepository().apply { add(server) }).unprotectRequest(registration.message, peer)!!
        for (value in 0L until 5L) {
            val notification = verified.protectResponse(CoapMessage.response(verified.message, CoapCode.CONTENT) { options { observe(value) } })
            val piv = OscoreOptionValue.decode(notification.options.oscore!!).partialIv ?: continue
            assertTrue(piv.readUnsigned() < store.durable.getValue(serverParameters.name), "Partial IV ${piv.readUnsigned()} was persisted first")
        }
        assertEquals(listOf(0L, 2, 4), store.writes, "the first response reuses the request nonce; four notifications take 0..3")
    }

    @Test
    fun aFailedWriteHandsOutNoNumberAndIsRetried() = runTest {
        for (failure in FlakyStore.Failure.entries) {
            val store = FlakyStore()
            val context = SecurityContext.derive(parameters, crypto, store, persistInterval = 5)
            val handedOut = context.take(5).toMutableList()

            store.failNext = failure
            assertFailsWith<StorageFullException>("$failure") { context.takeSequenceNumber() }
            assertEquals(5, context.peekSequenceNumber(), "$failure: the number was not handed out")

            handedOut += context.take(3)
            assertEquals(listOf(0L, 5, 10, 10), store.writes, "$failure: the next take wrote the same limit again")
            assertEquals((0L..7L).toList(), handedOut)
            assertRestartReusesNothing(store, handedOut, "$failure")
        }
    }

    @Test
    fun aCancelledWriteHandsOutNoNumberAndIsRetried() = runTest {
        val store = StuckStore()
        val context = SecurityContext.derive(parameters, crypto, store, persistInterval = 5)
        val handedOut = context.take(5).toMutableList()

        store.stuck = CompletableDeferred()
        val take = launch { handedOut += context.takeSequenceNumber() }
        store.entered.await()
        take.cancelAndJoin()
        assertEquals(5, context.peekSequenceNumber(), "the cancelled take handed out nothing")
        assertEquals(5, store.durable[parameters.name], "the cancelled write did not become durable")

        store.stuck = null
        handedOut += context.take(3)
        assertEquals((0L..7L).toList(), handedOut)
        assertEquals(10, store.durable[parameters.name], "the next take wrote again")
        assertRestartReusesNothing(store, handedOut, "cancelled")
    }

    @Test
    fun aStoreThatAlwaysFailsStopsEveryTakeAtTheLimit() = runTest {
        val store = FlakyStore()
        val context = SecurityContext.derive(parameters, crypto, store, persistInterval = 5)
        val handedOut = context.take(5)

        store.failAlways = true
        repeat(4) { assertFailsWith<StorageFullException>("take ${it + 1} past the limit") { context.takeSequenceNumber() } }
        assertEquals(5, context.peekSequenceNumber())
        assertEquals(listOf(0L, 5, 10, 10, 10, 10), store.writes, "every take at the limit tries to write")

        store.failAlways = false
        assertEquals(5, context.takeSequenceNumber(), "once the store recovers, numbers continue")
        assertRestartReusesNothing(store, handedOut + 5, "recovered")
    }

    /**
     * A client of two servers that gave it the same identifiers: their contexts have one name and two keys. Were the
     * second to write its own limit, the first would start below numbers it has used.
     */
    @Test
    fun aSecondContextOfTheSameNameNeverTakesTheFirstOnesLimitBack() = runTest {
        val store = FlakyStore()
        val first = SecurityContext.derive(parameters, crypto, store, persistInterval = 5)
        val otherServer = SecurityContextParameters(ByteArray(16) { 9 }, parameters.senderId, parameters.recipientId)
        val second = SecurityContext.derive(otherServer, crypto, store, persistInterval = 5)

        val handedOut = first.take(20)
        val refused = runCatching { second.take(6) }.exceptionOrNull()
        assertRestartReusesNothing(store, handedOut, "two servers")
        assertIs<IllegalStateException>(refused)
        assertContains(refused.message.orEmpty(), parameters.name)
    }

    /** The contract of [SequenceNumberStore.load]: a value above the context's own looks like that of another context. */
    @Test
    fun aStoreThatAddsAMarginStopsTheContext() = runTest {
        val exact = FlakyStore()
        val padding = object : SequenceNumberStore {
            override suspend fun load(contextName: String): Long? = exact.load(contextName)?.plus(1)

            override suspend fun store(contextName: String, limit: Long) = exact.store(contextName, limit)
        }
        exact.store(parameters.name, 0)
        val context = SecurityContext.derive(parameters, crypto, padding, persistInterval = 5)
        val handedOut = context.take(5)
        assertFailsWith<IllegalStateException> { context.takeSequenceNumber() }
        assertRestartReusesNothing(exact, handedOut, "a margin")
    }

    /** The mistake that RFC 8613 §7.2 is about: one key, derived twice. */
    @Test
    fun aContextDerivedAgainStopsTheOneBeforeItInsteadOfRepeatingItsNumbers() = runTest {
        val store = FlakyStore()
        val before = SecurityContext.derive(parameters, crypto, store, persistInterval = 5)
        val handedOut = before.take(3).toMutableList()
        val after = SecurityContext.derive(parameters, crypto, store, persistInterval = 5)
        handedOut += after.take(5)

        val refused = runCatching { repeat(5) { handedOut += before.takeSequenceNumber() } }.exceptionOrNull()
        assertEquals(handedOut.distinct(), handedOut)
        assertIs<IllegalStateException>(refused)
        handedOut += after.take(20)
        assertRestartReusesNothing(store, handedOut, "derived again")
    }

    @Test
    fun derivationRecordsANewContextOnlyOnce() = runTest {
        val store = FlakyStore()
        SecurityContext.derive(parameters, crypto, store)
        SecurityContext.derive(parameters, crypto, store)
        assertEquals(listOf(0L), store.writes, "the first derivation records the context; the second restores it")
        assertEquals(0, SecurityContext.derive(parameters, crypto, store).peekSequenceNumber())
    }

    /** Counts HMAC calls: HKDF makes every key with them (RFC 8613 §3.2.1), so zero means no key exists. */
    private class CountingCrypto(private val delegate: CryptoBackend) : CryptoBackend by delegate {
        var hmacCalls = 0

        override suspend fun hmac(algorithm: HashAlgorithm, key: ByteArray, data: ByteArray): ByteArray {
            hmacCalls++
            return delegate.hmac(algorithm, key, data)
        }
    }

    @Test
    fun aFailingLoadReachesTheCallerBeforeAnyKeyExists() = runTest {
        val store = FlakyStore().apply { failLoad = true }
        val counting = CountingCrypto(crypto)
        assertIs<StorageFullException>(assertNotDerived { SecurityContext.derive(parameters, counting, store) })
        assertEquals(0, counting.hmacCalls, "no key was derived")
        assertTrue(store.writes.isEmpty(), "nothing was recorded")
    }

    @Test
    fun aFirstWriteFailingBeforeItIsDurableLeavesTheContextNew() = runTest {
        val store = FlakyStore().apply { failNext = FlakyStore.Failure.BEFORE_WRITE }
        val counting = CountingCrypto(crypto)
        assertIs<StorageFullException>(assertNotDerived { SecurityContext.derive(parameters, counting, store) })
        assertEquals(0, counting.hmacCalls, "no key was derived")

        val context = SecurityContext.derive(parameters, crypto, store)
        assertEquals(listOf(0L, 0), store.writes, "the next derivation still sees a new context and records it")
        assertEquals(0, context.peekSequenceNumber())
    }

    @Test
    fun aFirstWriteFailingAfterItIsDurableMakesTheNextDerivationARestore() = runTest {
        val store = FlakyStore().apply { failNext = FlakyStore.Failure.AFTER_WRITE }
        assertIs<StorageFullException>(assertNotDerived { SecurityContext.derive(parameters, crypto, store) })
        assertEquals(0, store.durable[parameters.name])

        val context = SecurityContext.derive(parameters, crypto, store)
        assertEquals(listOf(0L), store.writes, "restored from the durable 0, so nothing is recorded again")
        assertEquals(0, context.peekSequenceNumber())
    }

    /** A store that gives up by itself has failed; a `CancellationException` would end the caller without a word. */
    @Test
    fun aStoreThatTimesOutOnItsOwnFailsTheDerivation() = runTest {
        val slow = object : SequenceNumberStore {
            override suspend fun load(contextName: String): Long? = withTimeout(1.milliseconds) { awaitCancellation() }

            override suspend fun store(contextName: String, limit: Long) = Unit
        }
        assertIs<TimeoutCancellationException>(assertNotDerived { SecurityContext.derive(parameters, crypto, slow) })
    }

    @Test
    fun theCallersCancellationDuringADerivationPasses() = runTest {
        val store = StuckStore().apply { stuck = CompletableDeferred() }
        var thrown: Throwable? = null
        val deriving = launch {
            try {
                SecurityContext.derive(parameters, crypto, store)
            } catch (e: Throwable) {
                thrown = e
                throw e
            }
        }
        store.entered.await()
        deriving.cancelAndJoin()
        assertIs<CancellationException>(thrown)
    }

    @Test
    fun derivationRejectsValuesOutsideThePartialIvRange() = runTest {
        for (value in listOf(-1L, SecurityContext.MAX_SEQUENCE_NUMBER + 2)) {
            val store = EphemeralSequenceNumberStore().apply { store(parameters.name, value) }
            val cause = assertNotDerived { SecurityContext.derive(parameters, crypto, store) }
            assertIs<IllegalStateException>(cause, "$value")
        }
        // 2^40 itself is a valid limit: the context is restored exhausted (§7.2.1).
        val exhausted = EphemeralSequenceNumberStore().apply { store(parameters.name, SecurityContext.MAX_SEQUENCE_NUMBER + 1) }
        val context = SecurityContext.derive(parameters, crypto, exhausted)
        assertEquals(OscoreError.SEQUENCE_EXHAUSTED, assertFailsWith<OscoreException> { context.takeSequenceNumber() }.error)
    }
}
