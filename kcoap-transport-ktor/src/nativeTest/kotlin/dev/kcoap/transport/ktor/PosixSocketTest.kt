@file:OptIn(ExperimentalForeignApi::class, ExperimentalAtomicApi::class)

package dev.kcoap.transport.ktor

import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.transport.ByteStreamConnection
import dev.kcoap.transport.DatagramEvent
import io.ktor.network.selector.SelectInterest
import io.ktor.network.selector.Selectable
import io.ktor.network.selector.SelectorManager
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException
import platform.posix.FD_SETSIZE
import platform.posix.O_RDONLY
import platform.posix.close
import platform.posix.dup
import platform.posix.open

/** Raises the process's limit of open descriptors to [count] if it is lower: macOS allows 256 by default. */
internal expect fun allowDescriptors(count: Int)

/** What only kcoap's own sockets on the native targets have: descriptors. */
class PosixSocketTest {
    /** The descriptor the next socket of the process gets. Nothing else may open one at the same time. */
    private fun nextDescriptor(): Int = open("/dev/null", O_RDONLY).also { close(it) }

    /**
     * Runs [block] while every descriptor below [FD_SETSIZE] but [free] ones is taken. Tests before this one may close
     * theirs late: [block] can take those that came free meanwhile with the function it gets.
     */
    private suspend fun withDescriptorsTaken(free: Int, block: suspend (takeFreed: () -> Unit) -> Unit) {
        allowDescriptors(2048)
        val null0 = open("/dev/null", O_RDONLY)
        val taken = mutableListOf(null0)
        fun takeFreed() {
            while (true) {
                val next = dup(null0)
                check(next >= 0) { "dup failed" }
                taken += next
                if (next >= FD_SETSIZE) break
            }
        }
        try {
            takeFreed()
            delay(50.milliseconds)
            takeFreed()
            val low = taken.filter { it < FD_SETSIZE }.takeLast(free)
            taken -= low.toSet()
            low.forEach { close(it) }
            block(::takeFreed)
        } finally {
            taken.forEach { close(it) }
        }
    }

    /**
     * ktor's selector cannot wait on a descriptor of FD_SETSIZE or above (select(2)). The sockets that come too late are
     * refused, and those there are go on.
     */
    @Test
    fun aSocketBeyondTheSelectorsLimitIsRefusedAndTheOthersGoOn() = real {
        val warnings = Channel<String>(Channel.UNLIMITED)
        val log = LogConfig.Builder().apply { sink = LogSink { warnings.trySend(it.message) } }.build()
        val scope = CoroutineScope(Dispatchers.IO)
        val listener = KtorTcpListener.bind("127.0.0.1", loggerFactory = LoggerFactory { log })
        val server = CoapServer(listOf(listener), scope) { resource("hello") { get { CoapResponse.content("Hello") } } }
        val client = CoapClient(listOf(KtorTcpConnector()), scope)
        val connector = KtorTcpConnector()
        val uri = "coap+tcp://127.0.0.1:${listener.localEndpoint.port}/hello"
        assertEquals("Hello", client.get(uri).payloadAsText())
        try {
            withDescriptorsTaken(free = 0) { takeFreed ->
                // The raw clients have descriptors above the limit too, which matters to blocking sockets no more
                // than the accepted ones' to the peer: it sees an end of stream at once.
                repeat(3) {
                    val peer = connectRaw(listener.localEndpoint)
                    assertEquals(0, peer.receive(1).size, "refused")
                    peer.close()
                }
                assertEquals("Hello", client.get(uri).payloadAsText(), "a connection there was goes on")

                takeFreed()
                val failure = assertFailsWith<IOException> { connector.connect(listener.localEndpoint) }
                assertTrue("ktor's selector serves only those below $FD_SETSIZE" in failure.message.orEmpty(), failure.message)
            }
            // The selector of a new transport needs two for itself, and would end the process without them.
            for (free in 0..1) withDescriptorsTaken(free) {
                assertFailsWith<IOException> { KtorTcpConnector() }
                assertFailsWith<IOException> { KtorTcpListener.bind("127.0.0.1") }
                assertFailsWith<IOException> { KtorUdpTransport.bind("127.0.0.1") }
            }
            withDescriptorsTaken(free = 2) { assertFailsWith<IOException> { KtorUdpTransport.bind("127.0.0.1") } }
            assertTrue(warnings.receive().startsWith("Refusing connections. Too many open sockets"))
            assertTrue(warnings.tryReceive().isFailure, "one warning for all of them: how often clients come is up to them")

            val peer = connectRaw(listener.localEndpoint)
            assertEquals(1, peer.receive(1).size, "with descriptors free again the server greets its peers")
            peer.close()
        } finally {
            connector.close()
            client.close()
            server.close()
            scope.cancel()
        }
    }

    /** Whichever closes first, the sockets or the selector they wait on. */
    @Test
    fun everyDescriptorIsReleased() = real {
        suspend fun round(closesSelectorFirst: Boolean) = coroutineScope {
            val selector = SelectorManager(Dispatchers.IO)
            val udp = KtorUdpTransport.bind("127.0.0.1", selector = selector)
            val listener = KtorTcpListener.bind("127.0.0.1", selector = selector)
            val connector = KtorTcpConnector(selector)
            val accepted = async { listener.accept() }
            val connections = listOf(connector.connect(listener.localEndpoint), assertNotNull(accepted.await()))
            val waiting = connections.map { async { runCatching { assertIs<ByteStreamConnection>(it).read(ByteArray(1), 0, 1) } } }
            val gone = KtorTcpListener.bind("127.0.0.1", selector = selector).run { close().let { localEndpoint } }
            assertFailsWith<IOException> { connector.connect(gone) }
            if (closesSelectorFirst) selector.close()
            connections.forEach { it.close() }
            listener.close()
            udp.close()
            selector.close()
            waiting.awaitAll()
        }
        // The first round opens what the runtime keeps.
        round(closesSelectorFirst = false)
        val before = nextDescriptor()
        repeat(50) { round(closesSelectorFirst = it % 2 == 0) }
        // The last selector may still be closing its own two; one leaked in every other round would make 25.
        val after = nextDescriptor()
        assertTrue(after < before + 10, "descriptor $before was the next before, $after after")
    }

    /** Counts what is waited for. */
    private class CountingSelector(private val delegate: SelectorManager) : SelectorManager by delegate {
        val waits = AtomicInt(0)

        override suspend fun select(selectable: Selectable, interest: SelectInterest) {
            if (interest != SelectInterest.CLOSE) waits.incrementAndFetch()
            delegate.select(selectable, interest)
        }
    }

    /**
     * A caller with a timeout of its own, on a socket where nothing arrives, joins the wait it left behind the last time
     * instead of waking the selector for a new one.
     */
    @Test
    fun waitsThatAreCancelledLeaveOneInTheSelector() = real {
        val selector = CountingSelector(SelectorManager(Dispatchers.IO))
        val udp = KtorUdpTransport.bind("127.0.0.1", selector = selector)
        val listener = KtorTcpListener.bind("127.0.0.1", selector = selector)
        val peer = connectRaw(listener.localEndpoint)
        val connection = assertIs<ByteStreamConnection>(listener.accept())
        try {
            for (wait in listOf<suspend () -> Unit>({ udp.receive() }, { listener.accept() }, { connection.read(ByteArray(1), 0, 1) })) {
                val before = selector.waits.load()
                repeat(20) { assertNull(withTimeoutOrNull(5.milliseconds) { wait() }) }
                assertEquals(before + 1, selector.waits.load())
            }

            // The wait that is left serves the next callers, and there is a new one after it.
            repeat(3) {
                coroutineScope {
                    val received = async(start = CoroutineStart.UNDISPATCHED) { udp.receive() }
                    udp.send(udp.localEndpoint, byteArrayOf(it.toByte()))
                    assertEquals(it.toByte(), assertIs<DatagramEvent.Received>(received.await()).datagram.single())
                }
            }
            peer.send(byteArrayOf(7))
            assertEquals(7, connection.readExactly(1).single())
        } finally {
            peer.close()
            connection.close()
            listener.close()
            udp.close()
            selector.close()
        }
    }

    /** Several may wait for one socket at a time, and closing it ends them all, with the wait nobody is left to. */
    @Test
    fun closingEndsAWaitThatWasCancelledAndThoseWhoJoinedIt() = real {
        val selector = CountingSelector(SelectorManager(Dispatchers.IO))
        val udp = KtorUdpTransport.bind("127.0.0.1", selector = selector)
        // On a busy machine the time can be over before the wait has begun.
        while (selector.waits.load() == 0) assertNull(withTimeoutOrNull(5.milliseconds) { udp.receive() })
        coroutineScope {
            val waiting = List(3) { async(start = CoroutineStart.UNDISPATCHED) { runCatching { udp.receive() } } }
            udp.close()
            for (result in waiting.awaitAll()) assertIs<IOException>(result.exceptionOrNull())
        }
        assertEquals(1, selector.waits.load())
        selector.close()
    }

    /** recv returns 0 for it, which is the end of the stream only when bytes were asked for. */
    @Test
    fun readingNoBytesIsNotTheEnd() = real {
        val listener = KtorTcpListener.bind("127.0.0.1")
        val peer = connectRaw(listener.localEndpoint)
        val connection = assertIs<ByteStreamConnection>(listener.accept())
        assertEquals(0, connection.read(ByteArray(1), 1, 0))
        peer.send(byteArrayOf(1))
        assertEquals(1, connection.readExactly(1).single())
        connection.close()
        peer.close()
        listener.close()
    }
}
