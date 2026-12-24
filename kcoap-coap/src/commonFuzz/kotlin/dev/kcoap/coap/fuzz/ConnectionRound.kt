package dev.kcoap.coap.fuzz

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.codec.CoapFormatException
import dev.kcoap.coap.codec.ReliableMessageCodec
import dev.kcoap.coap.codec.ReliableStreamDecoder
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.coap.stack.ReliableTransportConfig
import dev.kcoap.testkit.ByteMutator
import dev.kcoap.testkit.InMemoryConnectionReset
import dev.kcoap.testkit.InMemoryConnections
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.CoapScheme
import dev.kcoap.transport.Connection
import dev.kcoap.transport.Connector
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.MessageConnection
import kotlin.random.Random
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope

/**
 * [DatagramRound] over connections (RFC 8323), TCP or WebSocket as the seed says: [clients] real clients whose
 * connections a [HostileConnector] sits on, and [attackers] with connections of their own, which send what they like,
 * their CSM and signaling messages included. Afterwards the server serves somebody new, and no connection, observer,
 * transfer, exchange or coroutine is left.
 *
 * @param mutates whether messages are changed on the way; without, every answer a client gets is checked.
 */
class ConnectionRound(
    test: TestScope,
    seed: Long,
    private val clients: Int,
    private val attackers: Int,
    private val mutates: Boolean,
) {
    val world = FuzzWorld(test, seed)
    private val random = world.random
    private val scheme = listOf(CoapScheme.COAP_TCP, CoapScheme.COAP_WS).random(random)
    private val connections = InMemoryConnections(chunkSize = listOf(5, 64, Int.MAX_VALUE).random(random))
    private val hostile = HostileConnector(world, connections.connector, mutates)
    private val resources = FuzzResources(world)
    private val usesQBlock = random.nextBoolean()
    private val base = "${scheme.scheme}://$HOST:$PORT"
    private lateinit var server: CoapServer

    /** Bodies the clients got and checked, to see that the rounds do more than fail. */
    var successes = 0
        private set

    suspend fun run() {
        val listener = connections.listen(PORT, scheme)
        val config = world.endpointConfig {
            maxConcurrentRequests = 24
            maxExchanges = 100
            maxExchangesPerPeer = 24
            reliable = reliable(maxConnections = 8)
        }
        val endpoint = CoapEndpoint(world.scope, config, listeners = listOf(listener))
        server = CoapServer(endpoint, world.serverConfig(usesQBlock)) { resources.routes(this) }

        // Nobody repeats a request on a connection, so a call has its effect at most once (RFC 8323 §3.3).
        // The name in full, and where messages are changed only once that is over: a changed byte makes the q= of a client
        // from an attacker's a=, or the call of one client from another's.
        val trusted = (if (mutates) listOf(clients) else (0..clients).toList()).map { "q=$it-" }
        resources.isTrusted = { context ->
            !(mutates && hostile.isActive) && context.query.any { query -> trusted.any { query.startsWith(it) } }
        }
        val legitimate = List(clients) { client(it, hostile) }
        val wires = List(attackers) { ConnectionWire(listener.localEndpoint) }
        val attack = legitimate.flatMap { client -> List(2) { world.scope.launch { client.run(random.nextInt(2, 7)) } } } +
            wires.map { wire -> world.scope.launch { wire.attacker.run(random.nextInt(20, 60)) } }
        val changes = world.scope.launch {
            while (true) {
                delay(random.nextInt(100, 6_000).milliseconds)
                resources.kinds.random(random).change()
                world.checkBounds(server)
                legitimate.forEach { world.checkBounds(it.client.endpoint) }
            }
        }
        attack.joinAll()
        changes.cancel()

        // Over: the attackers hang up, the clients' connections are good again, and somebody new asks.
        hostile.isActive = false
        wires.forEach { it.close() }
        delay(PAUSE)
        world.checkBounds(server)
        val late = client(clients, connections.connector)
        late.mustSucceed(observes = false)
        // The observations are gone with their connections (RFC 8323 §7.4). A server that got half a frame reads nothing
        // more on one, and the client leaves it once it is idle: after a call that gets no answer, and the
        // deregistration that follows, which gets none either.
        delay(PAUSE * 2)
        if (server.stats().observers != 0) world.violation("observers left without a connection: ${server.stats()}")
        late.mustSucceed(observes = true)
        successes = legitimate.sumOf { it.successes }

        resources.kinds.first().change()
        delay(server.endpoint.parameters.exchangeLifetime * 2)
        val held = server.stats()
        // A handler that ended after its connection may have left a transfer, which counts until the next one (ServerStats).
        if (held.observers + held.qBlock1Bodies + held.qBlock2Bodies != 0) {
            world.violation("the server still holds $held of peers whose connections ended")
        }
        world.checkEmpty("the server", server.endpoint)
        (legitimate + late).forEachIndexed { index, client ->
            world.checkEmpty("client $index", client.client.endpoint)
            client.client.close()
            client.client.endpoint.close()
        }
        server.close()
        server.endpoint.close()
        world.end()
    }

    private fun client(index: Int, connector: Connector): FuzzedClient {
        val config = world.endpointConfig { reliable = reliable(maxConnections = 8) }
        val client = CoapClient(CoapEndpoint(world.scope, config, connectors = listOf(connector)), world.clientConfig(usesQBlock))
        return FuzzedClient(world, client, base, resources, "$index-", isStrict = !mutates || index == clients)
    }

    private fun reliable(maxConnections: Int) = ReliableTransportConfig(
        maxMessageSize = listOf(300L, 1_152L, ReliableTransportConfig.DEFAULT_MAX_MESSAGE_SIZE).random(random),
        keepAliveInterval = if (random.nextInt(3) == 0) 20.seconds else null,
        maxPendingConnections = 4,
        maxConnections = maxConnections,
    )

    /** The connections of one [attacker], one after the other: it opens the next when the server ended the last. */
    private inner class ConnectionWire(private val address: Endpoint) : Attacker.Wire {
        private val random = Random(this@ConnectionRound.random.nextLong())
        private val mutator = MessageMutator(random)
        private val codec = if (scheme == CoapScheme.COAP_WS) ReliableMessageCodec.WebSocket else ReliableMessageCodec.Tcp
        private var connection: Connection? = null
        private var isOver = false
        val attacker = Attacker(world, resources, this)
        override val hasMessageIds: Boolean get() = false

        override suspend fun send(message: CoapMessage, isBroken: Boolean): List<CoapMessage> {
            val open = connection ?: open()
            if (random.nextInt(12) == 0) write(open, codec.encode(mutator.signaling(message)))
            if (random.nextInt(60) == 0) open.close()
            val bytes = codec.encode(message)
            if (!isBroken) return listOf(message).also { write(open, bytes) }
            val broken = ByteMutator.mutate(bytes, random)
            write(open, broken)
            val (read, isWhole) = decode(broken)
            // Half a frame would join what follows, and nobody could say what the server reads.
            if (!isWhole) open.close()
            return read
        }

        /** The messages in [bytes], and whether nothing is left after them. */
        private fun decode(bytes: ByteArray): Pair<List<CoapMessage>, Boolean> = try {
            if (scheme == CoapScheme.COAP_WS) {
                listOf(codec.decode(bytes)) to true
            } else {
                val decoder = ReliableStreamDecoder()
                decoder.feed(bytes) to (decoder.pendingBytes == 0)
            }
        } catch (_: CoapFormatException) {
            emptyList<CoapMessage>() to false
        }

        suspend fun close() {
            isOver = true
            connection?.close()
        }

        private suspend fun open(): Connection {
            val open = connections.connector.connect(address)
            connection = open
            world.scope.launch { read(open) }
            // Mostly its CSM first, as it must be (RFC 8323 §5.3).
            if (random.nextInt(8) != 0) write(open, codec.encode(CoapMessage.build { code = CoapCode.CSM }))
            return open
        }

        private suspend fun write(connection: Connection, bytes: ByteArray) {
            try {
                when (connection) {
                    is ByteStreamConnection -> connection.write(bytes)
                    is MessageConnection -> connection.send(bytes)
                }
            } catch (_: IllegalStateException) {
                // Closed by the server.
            }
        }

        private suspend fun read(from: Connection) {
            try {
                when (from) {
                    is ByteStreamConnection -> {
                        val decoder = ReliableStreamDecoder()
                        val buffer = ByteArray(1_024)
                        while (true) {
                            val count = from.read(buffer, 0, buffer.size)
                            if (count < 0) break
                            decoder.feed(buffer.copyOf(count)).forEach { attacker.receive(it) }
                        }
                    }
                    is MessageConnection -> while (true) attacker.receive(codec.decode(from.receive() ?: break))
                }
            } catch (e: CoapFormatException) {
                world.violation("the server sent what is no message: $e")
            } catch (_: InMemoryConnectionReset) {
                // Gone.
            }
            if (connection === from) connection = null
            if (!isOver) from.close()
        }
    }

    private companion object {
        const val HOST = "127.0.0.1"
        const val PORT = 5683

        /** Longer than an idle connection stays open and than any handler or answer takes. */
        val PAUSE = 100.seconds
    }
}
