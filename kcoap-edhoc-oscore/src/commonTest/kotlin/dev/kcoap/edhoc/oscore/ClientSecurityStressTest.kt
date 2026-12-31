package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ResponseVerification
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.OscoreServer
import dev.kcoap.testkit.Stress
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull

/** The client side of EDHOC and OSCORE on real threads: one object of each kind serves everything a client does. */
class ClientSecurityStressTest {
    private val crypto = DefaultCryptoBackend()
    private val peer = Endpoint.Udp("192.0.2.1", 5683)
    private val resource = CoapUri.parse("coap://192.0.2.100/.well-known/edhoc")
    private val request = CoapMessage.request(CoapCode.GET) { options { uriPath("lights") } }

    private class Server(val edhoc: EdhocServer, val security: ServerMessageSecurity)

    private suspend fun server(peers: Peers): Server {
        val contexts = InMemoryContextRepository()
        val edhoc = EdhocServer(peers.responderConfig(), crypto, contexts)
        return Server(edhoc, CombinedRequestServer(edhoc, OscoreServer(contexts)))
    }

    private suspend fun ProtectedRequest.assertAnswered(server: ServerMessageSecurity) {
        val received = assertNotNull(server.unprotectRequest(message, peer))
        val answer = CoapMessage.response(received.message, CoapCode.CONTENT) { payload("on") }
        val verified = assertIs<ResponseVerification.Verified>(unprotectResponse(received.protectResponse(answer)))
        assertEquals("on", verified.message.payload.decodeToString())
        onExchangeEnded()
    }

    /** Runs of one handshake object at the same time are sessions of their own, each with its keys. */
    @Test
    fun oneHandshakeObjectRunsSeveralSessionsAtOnce() = runTest {
        val peers = Peers.create(crypto)
        val server = server(peers)
        val handshake = EdhocClientHandshake(peers.initiatorConfig(), crypto, resource) {
            server.edhoc.handle(it.payload, peer, it.options.echo)
        }
        Stress.run(iterations = 12, parallelism = 1) {
            val sessions = Stress.race(*Array(4) { suspend { handshake.run() } }).map { it.getOrThrow() }
            assertEquals(4, sessions.map { it.edhoc.peerConnectionIdentifier }.toSet().size, "a C_R for each")
            for (session in sessions) {
                val protected = OscoreClient(session.oscore).protectRequest(request, peer)
                assertNotNull(protected).assertAnswered(server.security)
            }
        }
        assertEquals(0, server.edhoc.pendingSessions())
    }

    /**
     * RFC 9668 §3.2.1: of the requests a client begins at once, one takes message_3 along, and the others wait for it.
     * All of them are answered.
     */
    @Test
    fun rfc9668Section3_2_1OneOfSeveralRequestsCarriesMessage3() = runTest {
        val peers = Peers.staticDiffieHellman(crypto)
        val server = server(peers)
        Stress.run(iterations = 25, parallelism = 4) {
            val handshake = EdhocClientHandshake(peers.initiatorConfig(), crypto, resource) {
                server.edhoc.handle(it.payload, peer, it.options.echo)
            }
            val security = handshake.runCombined().security
            val combined = Stress.race(
                *Array(6) {
                    suspend {
                        val exchange = assertNotNull(security.protectRequest(request, peer))
                        exchange.assertAnswered(server.security)
                        EDHOC_OPTION in exchange.message.options
                    }
                },
            ).map { it.getOrThrow() }
            assertEquals(1, combined.count { it }, "requests with message_3 in handshake $iteration")
            assertEquals(false, security.isMessage3Pending())
        }
    }

    /** ADR 0008: whatever is installed and removed meanwhile, a request goes out protected or not at all. */
    @Test
    fun aRequestIsNeverSentUnprotectedWhileProtectionsChange() = runTest {
        val peers = Peers.create(crypto)
        val server = server(peers)
        val handshake = EdhocClientHandshake(peers.initiatorConfig(), crypto, resource) {
            server.edhoc.handle(it.payload, peer, it.options.echo)
        }
        val oscore = OscoreClient(handshake.run().oscore)
        val security = PeerSecurity()
        val others = List(4) { Endpoint.Udp("192.0.2.${100 + it}", 5683) }
        Stress.run(iterations = 150, parallelism = 1) {
            Stress.race(
                { security.install(peer, oscore) },
                { security.remove(peer) },
                *Array(others.size) { suspend { security.install(others[it], oscore) } },
                *Array(others.size) { suspend { if (iteration % 2 == 1) security.remove(others[it]) } },
                *Array(3) {
                    suspend {
                        val exchange = try {
                            assertNotNull(security.protectRequest(request, peer), "sent in plaintext")
                        } catch (_: MessageSecurityException) {
                            null // Not installed at this moment.
                        }
                        exchange?.assertAnswered(server.security)
                    }
                },
            ).forEach { it.getOrThrow() }
        }
        for (other in others) security.install(other, oscore)
        for (other in others) assertNotNull(security.protectRequest(request, other)).assertAnswered(server.security)
    }

    /** Many handshakes that end at the same time install their protections, and none is lost. */
    @Test
    fun protectionsInstalledAtOnceAreAllThere() = runTest {
        val protection = object : ClientMessageSecurity {
            override suspend fun prepareBody(request: CoapMessage, peer: Endpoint, mayWait: Boolean) = true

            override suspend fun protectRequest(
                request: CoapMessage, peer: Endpoint, maxMessageSize: Int,
            ): ProtectedRequest? = null
        }
        Stress.run(iterations = 40, parallelism = 1) {
            val security = PeerSecurity()
            val servers = List(4) { part -> List(200) { Endpoint.Udp("192.0.2.$part", 1024 + it) } }
            Stress.race(
                *Array(servers.size) { suspend { for (server in servers[it]) security.install(server, protection) } },
            ).forEach { it.getOrThrow() }
            assertEquals(emptyList(), servers.flatten().filterNot { security.isProtected(it) }, "lost")
        }
    }

    private companion object {
        /** RFC 9668 §3.1. */
        const val EDHOC_OPTION = 21
    }
}
