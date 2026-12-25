package dev.kcoap.oscore.fuzz

import dev.kcoap.coap.fuzz.DatagramRound
import dev.kcoap.coap.fuzz.FuzzWorld
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.InstantCrypto
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.oscore.SecurityContextParameters
import dev.kcoap.oscore.ephemeralContext
import dev.kcoap.oscore.restoredContext
import kotlinx.coroutines.test.TestScope

/**
 * OSCORE (RFC 8613) for the clients and the server of a [DatagramRound], a context for each client. The server's are
 * sometimes those of a restarted one, which asks for a freshness proof (Appendix B.1.2), and one client in four has
 * the identifiers of its context but another Master Secret, so that nothing it sends or gets ever verifies.
 */
internal class OscoreProtection private constructor(private val world: FuzzWorld) : DatagramRound.Security {
    private val random = world.random
    private val crypto = InstantCrypto(FuzzCrypto(DefaultCryptoBackend(), random))
    private val contexts = InMemoryContextRepository()

    override val allowsQBlock: Boolean get() = true
    override val server: ServerMessageSecurity = OscoreServer(contexts, world.loggerFactory)

    override suspend fun client(index: Int, clients: Int): ClientMessageSecurity {
        val secret = random.nextBytes(16)
        val id = byteArrayOf(index.toByte())
        val here = SecurityContextParameters(secret, senderId = SERVER_ID, recipientId = id)
        contexts.add(if (random.nextInt(3) == 0) restoredContext(here, crypto) else ephemeralContext(here, crypto))
        val isStranger = index < clients && random.nextInt(4) == 0
        val there = SecurityContextParameters(if (isStranger) random.nextBytes(16) else secret, senderId = id, recipientId = SERVER_ID)
        return OscoreClient(ephemeralContext(there, crypto), world.loggerFactory)
    }

    companion object {
        private val SERVER_ID = byteArrayOf(0x7F)

        suspend fun of(world: FuzzWorld) = OscoreProtection(world)
    }
}

/** Protected clients whose messages are lost, replayed, sent from elsewhere and changed, beside unprotected attackers. */
internal suspend fun TestScope.oscoreRound(seed: Long) =
    DatagramRound(this, seed, clients = 2, attackers = 1, mutates = true, protect = OscoreProtection::of).run()
