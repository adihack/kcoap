package dev.kcoap.oscore

import dev.kcoap.common.constantTimeEquals
import dev.kcoap.common.toHex
import dev.kcoap.common.wipe
import dev.kcoap.crypto.CryptoBackend
import kotlin.time.TimeMark
import kotlin.time.TimeSource
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * The server side of RFC 8613 Appendix B.2: a server that shares a Master Secret with each of its [clients] and stores
 * nothing. After a restart of either side the two agree on fresh keys, for one more round trip of the client's first
 * request.
 *
 * ```
 * val clients = ServerRederivation(
 *     listOf(SecurityContextParameters(masterSecret, senderId = byteArrayOf(1), recipientId = byteArrayOf(0))),
 *     crypto,
 * )
 * val server = CoapServer(transport, scope, CoapServerConfig(security = OscoreServer(clients))) { ... }
 * ```
 *
 * The other side is a [ClientRederivation], or another implementation of Appendix B.2, such as libcoap with
 * `rfc8613_b_2`. Two endpoints that are client and server to each other have one of each on both sides, with the same
 * parameters; the contexts of the two directions are independent.
 *
 * **What happens.** A request whose 'kid context' this server does not know, request #1, is verified with keys made of
 * it and answered with a protected 4.01 that carries a random R2. It never reaches a resource, since it may be a
 * recorded one. The client answers with request #2 under keys made of R2 and a random string of its own. That one is
 * processed, and its context replaces the one the client had. kcoap-coap's client does all this without its caller
 * noticing.
 *
 * **What it gives, and what not.**
 * - A request is processed once, also when somebody recorded it and sends it again after a restart. Request #2 is at
 *   most three minutes old, since this server takes an R2 for 93 to 186 seconds ([timeSource]). It is no proof that the
 *   request was sent just now: somebody on the path can hold it back that long, and any later request for as long as
 *   they like. A resource that needs that sets `RequestFreshness` of kcoap-coap's server.
 * - No forward secrecy: whoever learns a Master Secret can read every session recorded before. EDHOC has that
 *   (kcoap-edhoc-oscore).
 * - An observation belongs to its context and ends when another replaces it, without a message, as after a restart. The
 *   client has to observe again.
 * - Both sides need a good source of random numbers. Without one, keep the sequence numbers in a [SequenceNumberStore].
 *
 * **What this server keeps** for each client that was added, whatever arrives: one context, and two keys at most to
 * recognize its own R2 (K_HMAC of Appendix B.2.1), which are erased with the first request #2. So nobody makes it grow,
 * and only a request that proves the Master Secret and answers this server's R2 replaces a context.
 * A forged request with a known 'kid' costs one derivation and one failed decryption, one that was recorded two
 * derivations and an encryption. How many run at once is limited by `CoapEndpointConfig.maxConcurrentRequests`.
 *
 * The [parameters][SecurityContextParameters] are needed for every run, so do not
 * [destroy][SecurityContextParameters.destroy] them while their client is here; one whose parameters are destroyed
 * keeps its context and gets no other. After [remove] they may be destroyed at once. They have no ID Context, which
 * Appendix B.2 chooses.
 *
 * Thread safe: one object serves every request of a server at once.
 *
 * @param clients the parameters of each client, whose Sender ID is their Recipient ID; no two may have the same one.
 * @param timeSource the clock for how long an R2 is taken. A monotonic clock may stand still while the device sleeps,
 *   as on Android, and then a request #2 that somebody held back may be older by that time.
 */
public class ServerRederivation(
    clients: List<SecurityContextParameters>,
    private val crypto: CryptoBackend,
    private val timeSource: TimeSource = TimeSource.Monotonic,
) : SecurityContextRepository {
    /** One client: what the application gave, and what this server keeps, the latter two under [lock]. */
    private class Client(val parameters: SecurityContextParameters) {
        val recipientId = parameters.recipientId.toHex()

        /** The context of the last completed run: the third one of its request #2. */
        var context: SecurityContext? = null

        /** What this server's R2 are made with until a run completes, the last one newest: two at most. */
        var runKeys: List<RunKey> = emptyList()
    }

    /**
     * K_HMAC (Appendix B.2.1). R2 are made with it for MAX_TRANSMIT_WAIT and taken for as long again, so that each of
     * them counts for that time at least: a copy of an old request #1 may have made the key just before the client
     * came.
     */
    private class RunKey(val bytes: ByteArray, made: TimeMark) {
        val retires: TimeMark = made + Rederivation.MAX_TRANSMIT_WAIT
        val expires: TimeMark = retires + Rederivation.MAX_TRANSMIT_WAIT
    }

    private val lock = Mutex()

    /** By Recipient ID; under [lock]. */
    private val clients = HashMap<String, Client>()

    init {
        for (parameters in clients) {
            val before = this.clients.put(parameters.recipientId.toHex(), client(parameters))
            require(before == null) { "Two clients have the Recipient ID ${parameters.recipientId.toHex()}" }
        }
    }

    private fun client(parameters: SecurityContextParameters): Client {
        Rederivation.requireNoIdContext(parameters)
        return Client(parameters)
    }

    /** Adds a client. One with the same Recipient ID is replaced and has to use the new [parameters] from now on. */
    public suspend fun add(parameters: SecurityContextParameters) {
        val client = client(parameters)
        lock.withLock { clients.put(client.recipientId, client)?.let(::giveUp) }
    }

    /**
     * Revokes the client with this [recipientId]: its context, its parameters, and a run under way. Its next request
     * gets 4.01, and its observations end as [MutableSecurityContextRepository.remove] describes. Returns whether there
     * was one.
     */
    public suspend fun remove(recipientId: ByteArray): Boolean = lock.withLock {
        val client = clients.remove(recipientId.toHex()) ?: return@withLock false
        giveUp(client)
        true
    }

    /** Nothing more is protected for [client]. Under [lock]. */
    private fun giveUp(client: Client) {
        client.context?.isGivenUp = true
        client.runKeys.forEach { it.bytes.wipe() }
        client.runKeys = emptyList()
    }

    /**
     * The context of the client [recipientId], for [OscoreServer]: the one that [idContext] names, or without one the
     * only one there is. For an ID Context this server does not know, that is a context made for this request alone,
     * with which it has yet to verify. Null for an unknown client, and when there is nothing to derive from.
     */
    override suspend fun find(recipientId: ByteArray, idContext: ByteArray?): SecurityContext? {
        // R2 of this server never looks like a wrapped one, and so neither does the ID Context of a client (step 3).
        val named = idContext?.let { Rederivation.unwrap(it) ?: it }
        // No context here has an empty one, and it is no R1 either.
        if (named?.isEmpty() == true) return null
        val client = lock.withLock {
            val client = clients[recipientId.toHex()] ?: return null
            client.usable()?.let { if (named == null || named.contentEquals(it.idContext)) return it }
            client
        }
        // Step 2: without an ID1 there is no first context. Destroyed parameters are a client that is gone.
        if (named == null || client.parameters.isDestroyed) return null
        return Rederivation.derive(client.parameters, named, isSent = false, crypto).also { context ->
            context.onVerified = { next(client, context) }
        }
    }

    /** The context of this client, unless its sequence numbers are used up, when it needs another (§7.2.1). */
    private fun Client.usable(): SecurityContext? = context?.takeUnless { it.isExhausted }

    /** What a request turned out to be that verified in a context which [find] made for it. */
    internal sealed interface Step {
        /** Request #2: its context is the client's now. */
        data object Accepted : Step

        /** The client has this [context] since [find]. The request goes through it, for its replay window. */
        class Known(val context: SecurityContext) : Step

        /** Request #1: response #1 goes out in the [second] context, with [r2]. */
        class Answer(val second: SecurityContext, val r2: ByteArray) : Step
    }

    /**
     * Steps 2 and 4 of Appendix B.2. The request in [context] is authentic, but may be a copy, and others of the client
     * may be here at the same time: what is known now decides, not what was when it arrived.
     */
    private suspend fun next(client: Client, context: SecurityContext): Step {
        val id = checkNotNull(context.idContext)
        val key = lock.withLock { client.liveKeys() }.firstOrNull { beginsWithR2(client, it, id) }
        if (key != null) {
            lock.withLock {
                // Not when another request was faster, maybe a copy of this one: then the keys and their R2 are gone.
                if (key in client.runKeys) {
                    giveUp(client)
                    client.context = context
                    context.onVerified = null
                    return Step.Accepted
                }
            }
        }
        return answer(client, id)
    }

    /** What R2 are recognized by; one that is found expired is erased. Under [lock]. */
    private fun Client.liveKeys(): List<RunKey> {
        val (expired, live) = runKeys.partition { it.expires.hasPassedNow() }
        expired.forEach { it.bytes.wipe() }
        runKeys = live
        return live
    }

    /** What the next R2 is made with: the newest key, or [fresh] once that retired. Under [lock]. */
    private fun Client.makingKey(fresh: RunKey): RunKey =
        liveKeys().lastOrNull()?.takeUnless { it.retires.hasPassedNow() } ?: fresh.also { runKeys += it }

    /**
     * Step 2 for a request in the context of [id1]: an R2 that this server sends once, and the second context, of R2 ||
     * ID1. Or no more of it, when that is the client's context by now.
     */
    private suspend fun answer(client: Client, id1: ByteArray): Step {
        val fresh = RunKey(crypto.randomBytes(KEY_LENGTH), timeSource.markNow())
        val key = lock.withLock {
            if (clients[client.recipientId] !== client) throw OscoreException(OscoreError.CONTEXT_NOT_FOUND, "revoked")
            client.usable()?.let { if (id1.contentEquals(it.idContext)) return Step.Known(it) }
            client.makingKey(fresh)
        }
        val s2 = crypto.randomBytes(Rederivation.NONCE_LENGTH)
        // How a CBOR byte string begins, and 'kid context' must not once it is not wrapped any more.
        if (s2[0].toInt() and MAJOR_TYPE == MAJOR_TYPE_BYTES) s2[0] = (s2[0].toInt() xor 0x80).toByte()
        val r2 = s2 + tag(client, key, s2)
        return Step.Answer(Rederivation.derive(client.parameters, r2 + id1, isSent = false, crypto), r2)
    }

    /** Whether [id] is an R2 made with [key] and something of the client's (step 4). */
    private suspend fun beginsWithR2(client: Client, key: RunKey, id: ByteArray): Boolean {
        val length = Rederivation.NONCE_LENGTH + Rederivation.TAG_LENGTH
        if (id.size <= length) return false
        val expected = tag(client, key, id.copyOf(Rederivation.NONCE_LENGTH))
        return constantTimeEquals(expected, id.copyOfRange(Rederivation.NONCE_LENGTH, length))
    }

    /**
     * HMAC(K_HMAC, S2), truncated. [key] may be wiped meanwhile. What comes out then is worth nothing: nobody takes an
     * R2 unless its key is still the client's.
     */
    private suspend fun tag(client: Client, key: RunKey, s2: ByteArray): ByteArray =
        crypto.hmac(client.parameters.hkdfAlgorithm, key.bytes, s2).copyOf(Rederivation.TAG_LENGTH)

    override fun toString(): String = "ServerRederivation"

    private companion object {
        const val KEY_LENGTH = 32

        /** The bits of a CBOR head that say what follows, and what they are for a byte string (RFC 8949 §3.1). */
        const val MAJOR_TYPE = 0xE0
        const val MAJOR_TYPE_BYTES = 0x40
    }
}
