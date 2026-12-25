package dev.kcoap.load

import dev.kcoap.coap.stack.CoapEndpointConfig
import io.ktor.network.selector.SelectorManager
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking

/** That the load program still does what it says; a soak or a benchmark is started by hand (docs/testing.md). */
class LoadProgramTest {
    @Test
    fun aBodyIsKnownByItsSeedAndSize() {
        assertNull(Bodies.problem(Bodies.of(7, 3_000), 7, 3_000))
        assertNotNull(Bodies.problem(Bodies.of(8, 3_000), 7, 3_000))
        assertNotNull(Bodies.problem(Bodies.of(7, 2_999), 7, 3_000))
        assertNotNull(Bodies.problem(Bodies.of(7, 3_000).also { it[2_999] = (it[2_999] + 1).toByte() }, 7, 3_000))
    }

    @Test
    fun anOptionNobodyAskedForIsRefused() {
        val options = Options.parse(listOf("--clients=3", "--minuts=1"))
        assertEquals(3, options.int("clients", 1))
        assertFailsWith<IllegalArgumentException> { options.requireAllRead() }
        assertFailsWith<IllegalArgumentException> { Options.parse(listOf("minutes")) }
    }

    @Test
    fun theProxyLosesAndRepeatsWhatItIsToldTo() {
        val loopback = InetAddress.getLoopbackAddress()
        fun arriving(loss: Double, duplicates: Double): Int = DatagramSocket(0, loopback).use { target ->
            target.soTimeout = 500
            val proxy = LossyProxy(InetSocketAddress("127.0.0.1", target.localPort), loss, duplicates)
            try {
                val there = InetSocketAddress(loopback, proxy.port)
                DatagramSocket().use { it.send(DatagramPacket(byteArrayOf(1), 1, there)) }
                generateSequence {
                    try {
                        DatagramPacket(ByteArray(10), 10).also(target::receive)
                    } catch (_: SocketTimeoutException) {
                        null
                    }
                }.count()
            } finally {
                proxy.close()
            }
        }
        assertEquals(1, arriving(loss = 0.0, duplicates = 0.0))
        assertEquals(2, arriving(loss = 0.0, duplicates = 1.0))
        assertEquals(0, arriving(loss = 1.0, duplicates = 0.0))
    }

    /** The two processes agree on the keys of OSCORE and EDHOC; a request that fails makes the run fail. */
    @Test
    fun aBenchmarkReachesItsServerInAnotherProcess() = runBlocking {
        val cases = "--cases=get-udp-oscore,edhoc-udp,notify-udp"
        val options = listOf(cases, "--clients=2", "--rounds=1", "--seconds=1", "--warmup=0", "--heap=128m")
        assertTrue(Bench(Options.parse(options)).run())
    }

    @Test
    fun clientsOfEveryKindGetTheirAnswers() = runBlocking {
        val tally = Tally()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val selector = SelectorManager(Dispatchers.IO)
        val keys = Keys.create()
        val serverConfig = CoapEndpointConfig { loggerFactory = tally.loggers("server") }
        val server = LoadServer.start(scope, selector, keys, tally, serverConfig)
        val devices = DeviceFactory(
            scope, selector, keys, tally.loggers("client"),
            CoapEndpointConfig { loggerFactory = tally.loggers("client") }, 30.seconds,
        ) { way -> listOf(server.udpPort, server.udpPort, server.tcpPort, server.webSocketPort)[way.ordinal] }
        try {
            val work = Work(server, tally, 1.minutes)
            var number = 0
            for ((way, protection) in Way.entries.flatMap { way -> Protection.entries.map { way to it } }) {
                val context = if (protection == Protection.OSCORE) {
                    keys.oscorePair(number++).also { server.contexts.add(it.second) }.first
                } else {
                    null
                }
                val device = devices.connect(way, protection, context)
                repeat(6) { work.next(device, mayFail = false) }
                if (device.renew(number % 2 == 0)) assertTrue(work.next(device, mayFail = false))
                device.leave()
            }
            assertEquals("", tally.describeProblems())
        } finally {
            devices.close()
            server.server.close()
            scope.cancel()
            selector.close()
        }
    }
}
