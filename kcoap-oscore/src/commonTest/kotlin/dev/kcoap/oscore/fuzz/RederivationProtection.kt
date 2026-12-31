package dev.kcoap.oscore.fuzz

import dev.kcoap.coap.fuzz.DatagramRound
import dev.kcoap.coap.fuzz.FuzzWorld
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.oscore.ClientRederivation
import dev.kcoap.oscore.InstantCrypto
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.oscore.SecurityContextParameters
import dev.kcoap.oscore.SecurityContextRepository
import dev.kcoap.oscore.ServerRederivation
import kotlinx.coroutines.test.TestScope

/**
 * OSCORE without stored state (RFC 8613 Appendix B.2) for the clients and the server of a [DatagramRound]. While the
 * attack goes on, the server loses all its contexts now and then, as one that restarts does, and clients give theirs up.
 * One client in four has another Master Secret than the server expects of it.
 */
internal class RederivationProtection private constructor(private val world: FuzzWorld) : DatagramRound.Security {
    private val random = world.random
    private val crypto = InstantCrypto(FuzzCrypto(DefaultCryptoBackend(), random))
    private val known = mutableListOf<SecurityContextParameters>()
    private val associations = mutableListOf<ClientRederivation>()
    private var contexts = ServerRederivation(emptyList(), crypto, world.timeSource)

    private val current = object : SecurityContextRepository {
        override suspend fun find(recipientId: ByteArray, idContext: ByteArray?): SecurityContext? =
            contexts.find(recipientId, idContext)
    }

    override val allowsQBlock: Boolean get() = true
    override val server: ServerMessageSecurity = OscoreServer(current, world.loggerFactory)

    override suspend fun client(index: Int, clients: Int): ClientMessageSecurity {
        val secret = random.nextBytes(16)
        val id = byteArrayOf(index.toByte())
        val here = SecurityContextParameters(secret, senderId = SERVER_ID, recipientId = id)
        known += here
        contexts.add(here)
        val isStranger = index < clients && random.nextInt(4) == 0
        val itsSecret = if (isStranger) random.nextBytes(16) else secret
        val there = SecurityContextParameters(itsSecret, senderId = id, recipientId = SERVER_ID)
        val association = ClientRederivation(there, crypto)
        associations += association
        return OscoreClient(association, world.loggerFactory)
    }

    override suspend fun checkBounds() {
        when (random.nextInt(6)) {
            0 -> restart()
            1 -> associations.random(random).renew()
        }
    }

    /** A new repository; the contexts of the one before it end, or are still used by what is under way. */
    private suspend fun restart() {
        val before = contexts
        contexts = ServerRederivation(known, crypto, world.timeSource)
        if (random.nextBoolean()) known.forEach { before.remove(it.recipientId) }
    }

    companion object {
        private val SERVER_ID = byteArrayOf(0x7F)

        suspend fun of(world: FuzzWorld) = RederivationProtection(world)
    }
}

/** The network of [oscoreRound], and contexts that both sides lose and derive anew all the time. */
internal suspend fun TestScope.rederivationRound(seed: Long) =
    DatagramRound(this, seed, clients = 2, attackers = 1, mutates = true, protect = RederivationProtection::of).run()
