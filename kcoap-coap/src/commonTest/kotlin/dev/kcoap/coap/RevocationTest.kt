package dev.kcoap.coap

import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.ObserverRemoved.Reason
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * What ends an observation on the server's side: its last message (RFC 7641 §4.2) reaches the client, and nothing
 * follows it. A scripted client ([QBlockPeer]) registers and acknowledges by hand, so the tests decide what the
 * server learns and when.
 */
class RevocationTest {
    /** An observable resource that answers with [reply]. */
    private class Counter(var reply: suspend RequestContext.() -> CoapResponse = { CoapResponse.content("state") }) : ObservableResource("counter") {
        override suspend fun handleGet(context: RequestContext): CoapResponse = context.reply()

        fun change() = notifyObservers()
    }

    private class Fixture(test: TestScope, private val config: CoapServerConfig, private val routes: ResourceBuilder.() -> Unit) {
        val stack = StackFixture(test)
        lateinit var server: CoapServer
        lateinit var peer: QBlockPeer

        val removals: List<Reason> get() = stack.events.filterIsInstance<EndpointEvent.ObserverRemoved>().map { it.reason }

        suspend fun start(): Fixture {
            server = stack.server(config, routes = routes)
            peer = QBlockPeer.of(stack, server)
            return this
        }

        /** Registers an observation of /counter and returns the server's answer. */
        suspend fun register(options: OptionSet.Builder.() -> Unit = {}): CoapMessage {
            peer.send(
                CoapMessage.request(CoapCode.GET) {
                    token = peer.token()
                    options {
                        uriPath("counter")
                        observe(0)
                        options()
                    }
                },
            )
            return assertNotNull(peer.next())
        }

        /** The next message, a Confirmable notification or ending, acknowledged. */
        suspend fun nextAcknowledged(): CoapMessage = assertNotNull(peer.next(), "a message").also {
            assertEquals(CoapMessageType.CON, it.type)
            peer.acknowledge(it)
        }
    }

    private suspend fun TestScope.fixture(
        config: CoapServerConfig = CoapServerConfig(),
        routes: ResourceBuilder.() -> Unit,
    ) = Fixture(this, config, routes).start()

    /**
     * RFC 7641 §4.2: the error that ends an observation is the last thing its client hears of it, so it must not get
     * lost behind an older notification. That one is outstanding when the handler fails, and its acknowledgement comes
     * before the ending was sent.
     */
    @Test
    fun rfc7641Section4_2TheLastNotificationSurvivesTheAcknowledgementOfAnOlderOne() = runTest {
        val counter = Counter()
        val f = fixture { add(counter) }
        assertEquals(0L, f.register().options.observe)
        counter.change()
        val older = assertNotNull(f.peer.next())
        assertEquals(CoapCode.CONTENT, older.code)

        counter.reply = { CoapResponse(CoapCode.FORBIDDEN) }
        counter.change()
        testScheduler.runCurrent()
        assertEquals(0, counter.observerCount)
        f.peer.acknowledge(older)

        val last = f.nextAcknowledged()
        assertEquals(CoapCode.FORBIDDEN, last.code)
        assertTrue(last.hasToken(older.token))
        assertNull(last.options.observe)
        assertEquals(listOf(Reason.ERROR_RESPONSE), f.removals)
        counter.change()
        assertNull(f.peer.next(), "nothing follows it")
    }
}
