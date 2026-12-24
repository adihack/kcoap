package dev.kcoap.edhoc.oscore.fuzz

import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.fuzz.DatagramRound
import dev.kcoap.coap.fuzz.FuzzWorld
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.common.KcoapException
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.EdhocInitiator
import dev.kcoap.edhoc.oscore.CombinedRequestServer
import dev.kcoap.edhoc.oscore.CountingContexts
import dev.kcoap.edhoc.oscore.EdhocClientHandshake
import dev.kcoap.edhoc.oscore.EdhocOverCoap
import dev.kcoap.edhoc.oscore.EdhocResource
import dev.kcoap.edhoc.oscore.EdhocServer
import dev.kcoap.edhoc.oscore.InstantCrypto
import dev.kcoap.edhoc.oscore.PeerSecurity
import dev.kcoap.edhoc.oscore.Peers
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.oscore.fuzz.FuzzCrypto
import dev.kcoap.testkit.ByteMutator
import kotlin.random.Random
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.TestScope

/**
 * EDHOC (RFC 9528) in front of the OSCORE of a [DatagramRound]: each client runs a handshake over the hostile network,
 * sequential or combined with its first request (RFC 9668), until one succeeds, while attackers POST message_1, true
 * and changed, to the EDHOC resource. No session starts without a client that ran one, and none waits for its message_3
 * for longer than its lifetime.
 */
internal class EdhocProtection private constructor(
    private val world: FuzzWorld,
    private val peers: Peers,
    private val messages1: List<ByteArray>,
    private val crypto: InstantCrypto,
) : DatagramRound.Security {
    private val random = world.random
    private val contexts = CountingContexts()
    private val edhoc = EdhocServer(
        peers.responderConfig(), crypto, contexts,
        sendMessage4 = false,
        maxPendingSessions = MOST_SESSIONS,
        maxPendingSessionsPerPeer = 3,
        timeSource = world.timeSource,
        loggerFactory = world.loggerFactory,
    )
    private var handshakes = 0

    override val allowsQBlock: Boolean = random.nextInt(4) == 0
    override val server: ServerMessageSecurity = CombinedRequestServer(edhoc, OscoreServer(contexts, world.loggerFactory))

    override val special: (Random) -> Pair<String, ByteArray> = { random ->
        // message_1 behind CBOR true, as a client POSTs it (RFC 9528 Appendix A.2.1), or what comes after a C_R.
        val message = byteArrayOf(if (random.nextInt(4) == 0) random.nextInt(-24, 24).toByte() else CBOR_TRUE) + messages1.random(random)
        EdhocOverCoap.WELL_KNOWN_PATH to if (random.nextBoolean()) message else ByteMutator.mutate(message, random)
    }

    override fun routes(builder: ResourceBuilder) {
        builder.resource(".well-known") { add(EdhocResource(edhoc)) }
    }

    override suspend fun client(index: Int, clients: Int): ClientMessageSecurity = PeerSecurity(setOf("/${EdhocOverCoap.WELL_KNOWN_PATH}"))

    override suspend fun connect(client: CoapClient, uri: String, security: ClientMessageSecurity) {
        val base = CoapUri.parse(uri)
        repeat(MOST_TRIES) {
            handshakes++
            try {
                val handshake = EdhocClientHandshake.over(client, base, peers.initiatorConfig(), crypto, loggerFactory = world.loggerFactory)
                val protection = if (random.nextBoolean()) {
                    handshake.runCombined().security
                } else {
                    OscoreClient(handshake.run().oscore, world.loggerFactory)
                }
                (security as PeerSecurity).install(client, base, protection)
                return
            } catch (_: KcoapException) {
                // How a handshake fails, whatever was done to its messages; the next one is a new session.
                delay(random.nextInt(0, 30).seconds)
            }
        }
    }

    override suspend fun checkBounds() {
        val waiting = edhoc.pendingSessions()
        if (waiting > MOST_SESSIONS) world.violation("$waiting sessions wait for message_3, more than $MOST_SESSIONS")
    }

    override suspend fun checkAfterwards() {
        if (edhoc.pendingSessions() != 0) world.violation("${edhoc.pendingSessions()} sessions still wait for message_3")
        if (contexts.added > handshakes) world.violation("${contexts.added} contexts came of $handshakes handshakes")
    }

    companion object {
        private const val CBOR_TRUE: Byte = 0xF5.toByte()
        private const val MOST_SESSIONS = 6

        /** Enough that the one after the attack, which nothing disturbs, needs the first only. */
        private const val MOST_TRIES = 4

        suspend fun of(world: FuzzWorld): EdhocProtection {
            val crypto = InstantCrypto(FuzzCrypto(DefaultCryptoBackend(), world.random))
            val peers = Peers.create(crypto)
            val messages1 = List(3) { EdhocInitiator(peers.initiatorConfig(), crypto).createMessage1() }
            return EdhocProtection(world, peers, messages1, crypto)
        }
    }
}

/** Clients that run EDHOC and speak OSCORE from then on, over a network that does everything to their messages. */
internal suspend fun TestScope.edhocRound(seed: Long) =
    DatagramRound(this, seed, clients = 2, attackers = 1, mutates = true, protect = EdhocProtection::of).run()
