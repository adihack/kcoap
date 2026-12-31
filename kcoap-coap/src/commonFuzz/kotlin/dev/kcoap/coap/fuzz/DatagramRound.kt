package dev.kcoap.coap.fuzz

import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.codec.CoapFormatException
import dev.kcoap.coap.codec.UdpMessageCodec
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.testkit.ByteMutator
import dev.kcoap.testkit.InMemoryNetwork
import dev.kcoap.testkit.InMemoryTransport
import dev.kcoap.transport.DatagramEvent
import dev.kcoap.transport.Endpoint
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.channels.ClosedReceiveChannelException
import kotlinx.coroutines.delay
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope

/**
 * One round over datagrams (RFC 7252): a server with small bounds and features chosen by the seed, [clients] real
 * clients on a [HostileNetwork], and [attackers] at addresses of their own, all at once. Then the attack stops, and
 *
 * - a client that has nothing to do with it is served as if nothing had been ([FuzzedClient.mustSucceed]);
 * - after the lifetimes the RFCs give them, no observer, transfer, exchange, handler, Message ID or deduplication
 *   entry is left, and once everything is closed, no coroutine;
 * - no invariant was broken on the way (see [FuzzWorld], [FuzzResources], [FuzzedClient] and [Attacker]).
 *
 * @param mutates whether the network changes messages, or only loses, repeats, delays and replays them; without, every
 *   answer a client gets is checked. With [protect], both.
 * @param isProxied whether a proxy (RFC 7252 §5.7.2) is between them, that clients and attackers ask for the server.
 */
class DatagramRound(
    test: TestScope,
    seed: Long,
    private val clients: Int,
    private val attackers: Int,
    private val mutates: Boolean,
    private val protect: (suspend (FuzzWorld) -> Security)? = null,
    private val isProxied: Boolean = false,
) {
    /** Message security for the server and each client (RFC 8613), and what else a server with it offers. */
    interface Security {
        /** May the clients and the server use Q-Block under it? */
        val allowsQBlock: Boolean
        val server: ServerMessageSecurity

        /** The protection of client number [index], of the [clients] under attack or the one after them. */
        suspend fun client(index: Int, clients: Int): ClientMessageSecurity

        /** What a client does before its first request, such as a handshake; it may fail while the network is hostile. */
        suspend fun connect(client: CoapClient, uri: String, security: ClientMessageSecurity) = Unit

        fun routes(builder: ResourceBuilder) = Unit

        /** What an attacker POSTs besides ([Attacker]). */
        val special: ((Random) -> Pair<String, ByteArray>)? get() = null

        /** Checks that its own state is bounded, while the attack goes on. */
        suspend fun checkBounds() = Unit

        /** Checks what is left of its own state, after everything's lifetime. */
        suspend fun checkAfterwards() = Unit
    }

    val world = FuzzWorld(test, seed)
    private val random = world.random
    private val network = InMemoryNetwork(world.scope, Random(random.nextLong()))
    private val hostile = HostileNetwork(world, network, mutates, if (protect == null) 100.seconds else 2.hours)
    private val resources = FuzzResources(world)
    private var usesQBlock = random.nextBoolean()
    private var security: Security? = null
    private lateinit var server: CoapServer
    private lateinit var address: Endpoint.Udp
    private var proxy: FuzzedProxy? = null

    /** Bodies the clients got and checked, to see that the rounds do more than fail. */
    var successes = 0
        private set

    suspend fun run() {
        val transport = network.attach()
        address = transport.localEndpoint
        val security = protect?.invoke(world).also { security = it }
        if (security != null) {
            resources.isTrusted = { it.securityIdentity != null }
            resources.mayAskForFreshRequests = true
            usesQBlock = usesQBlock && security.allowsQBlock
        }
        val endpoint = CoapEndpoint(transport, world.scope, serverEndpointConfig())
        server = CoapServer(endpoint, world.serverConfig(usesQBlock, security?.server)) {
            resources.routes(this)
            security?.routes(this)
        }
        if (isProxied) proxy = proxy()

        val legitimate = List(clients) { index -> client(index) }
        val raw = List(attackers) { network.attach() }
        // Between the proxy and the server somebody may change what is for an attacker, too.
        val isStrict = !isProxied || !mutates
        val villains = raw.map { Attacker(world, resources, DatagramWire(it), security?.special, isStrict) }
        val readers = raw.zip(villains) { from, attacker -> world.scope.launch { read(from, attacker) } }
        val attack = legitimate.map { client ->
            world.scope.launch {
                connect(client)
                repeat(2) { launch { client.run(random.nextInt(2, 7)) } }
            }
        } +
            villains.map { world.scope.launch { it.run(random.nextInt(20, 60)) } }
        val changes = world.scope.launch {
            while (true) {
                delay(random.nextInt(100, 6_000).milliseconds)
                resources.kinds.random(random).change()
                world.checkBounds(server)
                proxy?.checkBounds()
                security?.checkBounds()
                legitimate.forEach { world.checkBounds(it.client.endpoint) }
            }
        }
        if (clients > 0 && random.nextInt(10) == 0) {
            delay(random.nextInt(0, 20_000).milliseconds)
            legitimate.first().client.close()
        }
        attack.joinAll()
        changes.cancel()

        // Over: the network is good again and nobody answers for the attackers. What waits for them is given up after
        // MAX_TRANSMIT_WAIT, handlers still running have ended, and somebody new asks.
        hostile.isActive = false
        delay(PAUSE)
        // Somebody who spoke for the server to the proxy left Message IDs there that the server has yet to use.
        if (isProxied && mutates) delay(server.endpoint.parameters.exchangeLifetime)
        world.checkBounds(server)
        proxy?.checkBounds()
        villains.forEach { it.checkAnswered() }
        raw.forEach { it.close() }
        readers.joinAll()
        val late = client(clients).also { connect(it) }
        late.mustSucceed(observes = false)

        // RFC 7641 §4.5: a Confirmable notification finds out that an observer is gone, at the latest after the interval
        // the server is configured with.
        repeat(3) {
            resources.kinds.forEach { it.change() }
            delay(FuzzWorld.CONFIRMABLE_INTERVAL + 100.seconds)
        }
        if (server.stats().observers != 0) {
            world.violation("observers left after nobody acknowledged a Confirmable notification: ${server.stats()}")
        }
        legitimate.forEachIndexed { index, client -> world.checkEmpty("client $index", client.client.endpoint) }
        late.mustSucceed(observes = true)
        successes = legitimate.sumOf { it.successes }

        // An observer that forgot its observation says so at the next notification (RFC 7641 §3.6).
        resources.kinds.first().change()
        delay(server.endpoint.parameters.exchangeLifetime * 2)
        val held = server.stats()
        // An expired Block1 transfer may count until the next one starts (ServerStats), which the late client's was.
        val uploads = if (late.client.config.qBlock.isEnabled) 0 else held.block1Transfers
        if (held.observers + uploads + held.qBlock1Bodies + held.qBlock2Bodies != 0) world.violation("the server still holds $held")
        world.checkEmpty("the server", server.endpoint)
        world.checkEmpty("the late client", late.client.endpoint)
        proxy?.checkEmpty(mutates)
        security?.checkAfterwards()
        (legitimate + late).forEach { it.client.close(); it.client.endpoint.close() }
        proxy?.close()
        server.close()
        server.endpoint.close()
        world.end()
    }

    private suspend fun read(from: InMemoryTransport, attacker: Attacker) {
        while (true) {
            val event = try {
                from.receive()
            } catch (_: ClosedReceiveChannelException) {
                return
            }
            if (event !is DatagramEvent.Received) continue
            val message = decode(event.datagram)
            if (message != null) {
                attacker.receive(message)
            } else {
                world.violation("the server sent what is no message: ${event.datagram.size} bytes")
            }
        }
    }

    private fun decode(bytes: ByteArray): CoapMessage? = try {
        UdpMessageCodec.decode(bytes)
    } catch (_: CoapFormatException) {
        null
    }

    /** A proxy that has the same bad network on both sides. */
    private suspend fun proxy(): FuzzedProxy {
        val outside = network.attach()
        val inside = network.attach()
        hostile.victims += inside.localEndpoint
        val upstream = CoapEndpoint(inside, world.scope, world.endpointConfig())
        val endpoint = CoapEndpoint(outside, world.scope, serverEndpointConfig())
        val proxy = FuzzedProxy(world, endpoint, upstream, outside.localEndpoint, address)
        if (!mutates && protect == null && proxy.verifiesClients) {
            // It asks for the attackers too, whose requests have another query than those of the clients.
            resources.isTrusted = {
                it.peer == inside.localEndpoint && it.query.firstOrNull()?.startsWith("q=") == true
            }
        }
        return proxy
    }

    private inner class DatagramWire(private val transport: InMemoryTransport) : Attacker.Wire {
        private val random = Random(this@DatagramRound.random.nextLong())
        override val hasMessageIds: Boolean get() = true

        override suspend fun send(message: CoapMessage, isBroken: Boolean): List<CoapMessage> {
            // One in four is for the proxy itself, or nonsense to it.
            val proxied = proxy?.takeIf { message.isRequest && random.nextInt(4) > 0 }?.addressed(message) ?: message
            var bytes = UdpMessageCodec.encode(proxied)
            if (isBroken) bytes = ByteMutator.mutate(bytes, random)
            if (bytes.isEmpty() || bytes.size > transport.maxDatagramSize) return emptyList()
            transport.send(proxy?.address ?: address, bytes)
            return listOfNotNull(decode(bytes))
        }
    }

    private suspend fun client(index: Int): FuzzedClient {
        val transport = network.attach()
        if (index < clients) hostile.victims += transport.localEndpoint
        if (!mutates || index == clients) resources.honest += transport.localEndpoint
        val protection = security?.client(index, clients)
        val config = world.clientConfig(usesQBlock && (index < clients || random.nextBoolean()), protection)
            .toBuilder().apply { proxy = this@DatagramRound.proxy?.uri }.build()
        val client = CoapClient(CoapEndpoint(transport, world.scope, world.endpointConfig()), config)
        val uri = "coap://${address.host}:${address.port}"
        val isStrict = !mutates || security != null || index == clients
        return FuzzedClient(world, client, uri, resources, "$index-", isStrict)
    }

    private suspend fun connect(client: FuzzedClient) {
        security?.connect(client.client, "coap://${address.host}:${address.port}", client.client.config.security ?: return)
    }

    private fun serverEndpointConfig() = world.endpointConfig {
        separateResponseDelay = listOf(1.seconds, 100.milliseconds, Duration.ZERO).random(random)
        maxConcurrentRequests = 24
        maxExchanges = 100
        maxExchangesPerPeer = 24
        maxDeduplicationEntries = 3_000
        maxDeduplicationEntriesPerPeer = 1_000
    }

    private companion object {
        /** MAX_TRANSMIT_WAIT (93 s) with room for what is on its way. */
        val PAUSE = 100.seconds
    }
}
