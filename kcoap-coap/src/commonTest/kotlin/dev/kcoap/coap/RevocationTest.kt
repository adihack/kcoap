package dev.kcoap.coap

import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.SecurityIdentity
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.coap.server.AccessPolicy
import dev.kcoap.coap.server.AccessRequest
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.QBlockServerConfig
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.ObserverRemoved.Reason
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * When the server ends an observation because its access policy no longer permits it or its security context is gone,
 * and how: the last message (RFC 7641 §4.2), if there can be one, reaches the client, and nothing follows it. A
 * scripted client ([QBlockPeer]) registers and acknowledges by hand, so the tests decide what the server learns and
 * when; message security is a toy, in which the OSCORE option names the sender.
 */
class RevocationTest {
    /** An observable resource that answers with [reply]. */
    private class Counter(
        override val notificationType: CoapMessageType = CoapMessageType.CON,
        var reply: suspend RequestContext.() -> CoapResponse = { CoapResponse.content("state") },
    ) : ObservableResource("counter") {
        override suspend fun handleGet(context: RequestContext): CoapResponse = context.reply()

        fun change() = notifyObservers()
    }

    private data class Kid(val kid: Int) : SecurityIdentity {
        override val description: String get() = "kid $kid"
    }

    /**
     * Requests with the OSCORE option come from the kid in it; the responses to them get an empty one. The context of a
     * [withdrawn] kid is gone: it is not current, and protects nothing but the first response to a request.
     */
    private class Toy : ServerMessageSecurity {
        val withdrawn = mutableSetOf<Int>()

        /** While set, every response waits for it to be protected. */
        var gate: CompletableDeferred<Unit>? = null

        /** What the question for a context fails with, if it does. */
        var failure: Exception? = null

        /** How many observations there are now, and were announced in all. */
        var observations = 0
        var announced = 0

        /** Throws what the calls about observations fail with, if they do. */
        var failHook: () -> Unit = {}

        override suspend fun unprotectRequest(request: CoapMessage, peer: Endpoint): UnprotectedRequest? {
            val kid = request.options.oscore?.first()?.toInt() ?: return null
            return Unprotected(kid, request.toBuilder().options { remove(CoapOptions.OSCORE.number) }.build())
        }

        private inner class Unprotected(private val kid: Int, override val message: CoapMessage) : UnprotectedRequest {
            override val identity: SecurityIdentity = Kid(kid)
            override val challenge: CoapMessage? get() = null
            private var responses = 0

            override suspend fun protectResponse(response: CoapMessage): CoapMessage {
                gate?.await()
                if (responses++ > 0 && kid in withdrawn) throw MessageSecurityException("withdrawn")
                return response.toBuilder().options { oscore(ByteArray(0)) }.build()
            }

            override suspend fun isCurrent(): Boolean {
                failure?.let { throw it }
                return kid !in withdrawn
            }

            override fun onObservationAdded() {
                failHook()
                observations++
                announced++
            }

            override fun onObservationRemoved() {
                failHook()
                observations--
            }
        }
    }

    private class Fixture(test: TestScope, private val config: CoapServerConfig, private val routes: ResourceBuilder.() -> Unit) {
        val stack = StackFixture(test)
        lateinit var server: CoapServer
        lateinit var peer: QBlockPeer

        /** The messages of the records at ERROR. */
        val errors = mutableListOf<String>()

        /** The messages of the records at WARN. */
        val warnings = mutableListOf<String>()

        val removals: List<Reason> get() = stack.events.filterIsInstance<EndpointEvent.ObserverRemoved>().map { it.reason }

        suspend fun start(): Fixture {
            val logs = LoggerFactory(LogConfig.build {
                sink = LogSink {
                    if (it.level == LogLevel.ERROR) errors += it.message
                    if (it.level == LogLevel.WARN) warnings += it.message
                }
            })
            server = stack.server(config, stack.endpointConfig().toBuilder().apply { loggerFactory = logs }.build(), routes = routes)
            peer = QBlockPeer.of(stack, server)
            return this
        }

        /** Registers an observation of /counter and returns the server's answer. */
        suspend fun register(kid: Int? = null, path: String = "counter", options: OptionSet.Builder.() -> Unit = {}): CoapMessage {
            peer.send(request(path, kid) { observe(0); options() })
            return assertNotNull(peer.next())
        }

        fun request(path: String, kid: Int? = null, options: OptionSet.Builder.() -> Unit = {}): CoapMessage =
            CoapMessage.request(CoapCode.GET) {
                token = peer.token()
                options {
                    uriPath(path)
                    kid?.let { oscore(byteArrayOf(it.toByte())) }
                    options()
                }
            }

        /** The next message, a Confirmable notification or ending, acknowledged. */
        suspend fun nextAcknowledged(): CoapMessage = assertNotNull(peer.next(), "a message").also {
            assertEquals(CoapMessageType.CON, it.type)
            peer.acknowledge(it)
        }
    }

    /** Every message until none has come for a while, the Confirmable ones acknowledged. */
    private suspend fun Fixture.settle(): List<CoapMessage> {
        val messages = mutableListOf<CoapMessage>()
        while (true) {
            val message = peer.next(5.seconds) ?: return messages
            if (message.type == CoapMessageType.CON) peer.acknowledge(message)
            messages += message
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

    /**
     * RFC 7641 §4.2: an observer that its resource's policy no longer permits gets what a GET would get now, 4.03
     * protected with the registration's context, and nothing after it; another observer of the resource goes on.
     */
    @Test
    fun rfc7641Section4_2ARevokedObserverGets4_03AndNothingMore() = runTest {
        val permitted = mutableSetOf(1, 2)
        val counter = Counter()
        val f = fixture(CoapServerConfig(security = Toy())) {
            access = AccessPolicy { request -> (request.securityIdentity as? Kid)?.kid in permitted }
            add(counter)
        }
        val revoked = f.register(kid = 1).token
        val other = f.register(kid = 2).token
        counter.change()
        val before = listOf(f.nextAcknowledged(), f.nextAcknowledged())
        assertTrue(before.all { it.code == CoapCode.CONTENT && it.options.observe != null }, "both hear of a change: $before")

        permitted -= 1
        counter.change()
        val after = listOf(f.nextAcknowledged(), f.nextAcknowledged())
        val last = after.single { it.hasToken(revoked) }
        assertEquals(CoapCode.FORBIDDEN, last.code)
        assertNull(last.options.observe)
        assertNotNull(last.options.oscore, "protected with the registration's context")
        assertEquals(0, last.payloadSize)
        assertEquals(CoapCode.CONTENT, after.single { it.hasToken(other) }.code)
        assertEquals(1, counter.observerCount)
        assertEquals(listOf(Reason.ACCESS_REVOKED), f.removals)

        counter.change()
        assertTrue(f.nextAcknowledged().hasToken(other))
        assertNull(f.peer.next(), "nothing more for the revoked observer")
    }

    /** RFC 7252 §5.9.2.2: an observer without message security is asked to authenticate instead, with 4.01. */
    @Test
    fun rfc7641Section4_2ARevokedObserverWithoutAnIdentityGets4_01() = runTest {
        var isOpen = true
        val counter = Counter()
        val f = fixture {
            // On an ancestor: the policy is the one that governs the resource now (ADR 0008).
            resource("open") {
                access = AccessPolicy { isOpen }
                add(counter)
            }
        }
        assertEquals(0L, f.register(path = "open/counter").options.observe)
        counter.change()
        assertEquals(CoapCode.CONTENT, f.nextAcknowledged().code)

        isOpen = false
        counter.change()
        val last = f.nextAcknowledged()
        assertEquals(CoapCode.UNAUTHORIZED, last.code)
        assertNull(last.options.observe)
        assertNull(last.options.echo, "no address check")
        assertEquals(0, counter.observerCount)
        assertEquals(listOf(Reason.ACCESS_REVOKED), f.removals)
    }

    /**
     * RFC 9177 §4.5: the same for an observation whose notifications are Q-Block2 bodies: no block goes out, only the
     * 4.03.
     */
    @Test
    fun rfc9177Section4_5ARevokedObserverGetsNoNotificationBody() = runTest {
        var isOpen = true
        val counter = Counter(reply = { CoapResponse.content(ByteArray(3000), ContentFormat.OCTET_STREAM) })
        val qBlock = QBlockServerConfig(isEnabled = true, withMessageSecurity = true)
        val f = fixture(CoapServerConfig(security = Toy(), qBlock = qBlock)) {
            access = AccessPolicy { isOpen }
            add(counter)
        }
        f.register(kid = 1) { qBlock2(BlockOption(0, true, 6)) }
        f.settle()
        counter.change()
        assertEquals(listOf(0L, 1L, 2L), f.settle().map { it.options.qBlock2?.number }, "a body of three blocks")

        isOpen = false
        counter.change()
        val last = f.settle().single()
        assertEquals(CoapCode.FORBIDDEN, last.code)
        assertNull(last.options.qBlock2)
        assertEquals(listOf(Reason.ACCESS_REVOKED), f.removals)
    }

    /**
     * ADR 0008: the policy decides for each notification on the registration's request, once however many changes it
     * carries, and does so before the handler reads the state.
     */
    @Test
    fun adr0008ThePolicyIsAskedOncePerNotificationWithTheRegistrationsRequest() = runTest {
        val asked = mutableListOf<AccessRequest>()
        var handled = 0
        val counter = Counter(reply = { CoapResponse.content("${++handled}") })
        val f = fixture(CoapServerConfig(security = Toy())) {
            access = AccessPolicy { request ->
                assertEquals(asked.size, handled, "before the handler")
                asked.add(request)
            }
            add(counter)
        }
        f.register(kid = 1)
        repeat(3) { counter.change() }

        assertEquals("2", f.nextAcknowledged().payloadAsText())
        assertNull(f.peer.next(), "three changes, one notification")
        val (registration, notification) = asked.also { assertEquals(2, it.size, "$it") }
        for (request in listOf(registration, notification)) {
            assertEquals(CoapCode.GET, request.method)
            assertEquals(listOf("counter"), request.path)
            assertSame<Any?>(counter, request.resource)
            assertEquals(f.peer.address, request.peer)
            assertEquals(Kid(1), request.securityIdentity)
            assertEquals(PeerIdentity.None, request.peerIdentity)
        }
    }

    /**
     * ADR 0008: a policy that fails permits nothing, so the observation ends, with 5.00 as a request would. An error of
     * JavaScript code, which is no exception, is such a failure too.
     */
    @Test
    fun adr0008APolicyThatThrowsEndsTheObservationWith5_00() = runTest {
        for (fail in listOf<() -> Nothing>({ error("the rights are not known") }, { throwNativeError() })) {
            var isBroken = false
            val counter = Counter()
            val f = fixture {
                access = AccessPolicy { if (isBroken) fail() else true }
                add(counter)
            }
            f.register()
            counter.change()
            assertEquals(CoapCode.CONTENT, f.nextAcknowledged().code)

            isBroken = true
            counter.change()
            val last = f.nextAcknowledged()
            assertEquals(CoapCode.INTERNAL_SERVER_ERROR, last.code)
            assertNull(last.options.observe)
            assertEquals(0, last.payloadSize, "the reason stays here")
            assertEquals(listOf(Reason.ERROR_RESPONSE), f.removals)
            assertTrue(f.errors.single().startsWith("The access policy of /counter failed"), "${f.errors}")
        }
    }

    /**
     * RFC 7641 §3.2: a resource removed when one of its notifications was already due has no policy any more, which
     * must not open it: the client gets the 4.04 of the removal, once.
     */
    @Test
    fun rfc7641Section3_2ANotificationOfARemovedResourceBecomesIts4_04() = runTest {
        var handled = 0
        val counter = Counter(reply = { CoapResponse.content("${++handled}") })
        val f = fixture { resource("hidden") { add(counter) } }
        f.register(path = "hidden/counter")

        counter.change()
        f.server.root.remove("hidden")

        assertEquals(CoapCode.NOT_FOUND, f.nextAcknowledged().code)
        assertNull(f.peer.next())
        assertEquals(1, handled, "the handler ran for the registration only")
        assertEquals(listOf(Reason.RESOURCE_REMOVED), f.removals)
    }

    /**
     * RFC 8613 §8.3: an error is protected like any response, so nothing can be said under a withdrawn context. The
     * observation ends without a message, before its handler runs; that of another context goes on.
     */
    @Test
    fun rfc8613Section8_3AnObservationWhoseContextIsGoneEndsWithoutAMessage() = runTest {
        val security = Toy()
        val readers = mutableListOf<SecurityIdentity?>()
        val counter = Counter(reply = { readers += securityIdentity; CoapResponse.content("state") })
        val f = fixture(CoapServerConfig(security = security)) { add(counter) }
        f.register(kid = 1)
        val other = f.register(kid = 2).token
        counter.change()
        assertEquals(2, f.settle().size, "both hear of a change")
        readers.clear()

        security.withdrawn += 1
        repeat(2) {
            counter.change()
            assertTrue(f.settle().single().hasToken(other))
        }

        assertEquals(listOf<SecurityIdentity?>(Kid(2), Kid(2)), readers, "the handler does not run for the first")
        assertEquals(1, counter.observerCount)
        assertEquals(listOf(Reason.SECURITY_CONTEXT_GONE), f.removals)
        assertEquals(emptyList(), f.errors)
    }

    /**
     * The context goes while the handler prepares the notification: neither a state nor an error is sent, and that is
     * no failure of the server.
     */
    @Test
    fun rfc8613Section8_3AContextThatGoesWhileTheNotificationIsPreparedEndsItToo() = runTest {
        val security = Toy()
        for (last in listOf(CoapResponse.content("state"), CoapResponse(CoapCode.FORBIDDEN))) {
            security.withdrawn.clear()
            var gate: CompletableDeferred<Unit>? = null
            val counter = Counter(reply = { gate?.await(); if (gate == null) CoapResponse.content("state") else last })
            val f = fixture(CoapServerConfig(security = security)) { add(counter) }
            f.register(kid = 1)
            counter.change()
            assertEquals(1, f.settle().size)

            gate = CompletableDeferred()
            counter.change()
            testScheduler.runCurrent()
            security.withdrawn += 1
            gate.complete(Unit)

            assertEquals(emptyList(), f.settle(), "$last")
            assertEquals(0, counter.observerCount)
            assertEquals(listOf(Reason.SECURITY_CONTEXT_GONE), f.removals, "$last")
            assertEquals(emptyList(), f.errors, "$last")
        }
    }

    /**
     * The context goes while the handler answers the registration, before anybody observes: the client gets its answer,
     * as to a plain GET, and no observer stays that would hear nothing until the resource next changes.
     */
    @Test
    fun aContextThatGoesWhileTheRegistrationIsAnsweredLeavesNoObserver() = runTest {
        val security = Toy()
        val counter = Counter(
            reply = {
                security.withdrawn += 1
                CoapResponse.content("state")
            },
        )
        val f = fixture(CoapServerConfig(security = security)) { add(counter) }

        val answer = f.register(kid = 1)

        assertEquals(CoapCode.CONTENT, answer.code)
        assertNull(answer.options.observe)
        assertEquals(0, counter.observerCount)
        assertEquals(0, security.observations)
        assertEquals(1, security.announced, "asked once the context counted as observed")
        counter.change()
        assertEquals(emptyList(), f.settle())
        assertEquals(emptyList(), f.errors)
    }

    /** A repository that fails once must not cost the client one of its places for ever. */
    @Test
    fun aFailingQuestionAtTheRegistrationLeavesNoObserver() = runTest {
        for (blocks in listOf(false, true)) {
            val security = Toy()
            val counter = Counter(
                reply = {
                    security.failure = IllegalStateException("the repository does not answer")
                    CoapResponse.content("state")
                },
            )
            val qBlock = QBlockServerConfig(isEnabled = true, withMessageSecurity = true)
            val config = CoapServerConfig(security = security, qBlock = qBlock, maxObserversPerPeer = 1)
            val f = fixture(config) { add(counter) }

            val failed = f.register(kid = 1) { if (blocks) qBlock2(BlockOption(0, true, 6)) }

            assertEquals(CoapCode.INTERNAL_SERVER_ERROR, failed.code)
            assertNull(failed.options.observe)
            assertEquals(0, counter.observerCount)
            assertEquals(0, security.observations)

            security.failure = null
            counter.reply = { CoapResponse.content("state") }
            val next = f.register(kid = 1) { if (blocks) qBlock2(BlockOption(0, true, 6)) }

            assertEquals(CoapCode.CONTENT, next.code)
            assertNotNull(next.options.observe)
            assertEquals(1, counter.observerCount)
        }
    }

    /**
     * RFC 9177 §4.5: a notification body on its way stops with the context: each further block would be protected with
     * it.
     */
    @Test
    fun rfc9177Section4_5ANotificationBodyStopsWhenItsContextIsGone() = runTest {
        val security = Toy()
        val counter = Counter(CoapMessageType.NON) { CoapResponse.content(ByteArray(3000), ContentFormat.OCTET_STREAM) }
        val qBlock = QBlockServerConfig(isEnabled = true, withMessageSecurity = true)
        val f = fixture(CoapServerConfig(security = security, qBlock = qBlock)) { add(counter) }
        f.register(kid = 1) { qBlock2(BlockOption(0, true, 2)) }
        f.settle()
        counter.change()
        assertEquals(47, f.settle().size, "a body goes out whole")

        counter.change()
        val set = f.peer.drain()
        assertEquals((0L..9L).toList(), set.map { it.options.qBlock2?.number }, "MAX_PAYLOADS blocks, then a pause (RFC 9177 §7.2)")
        security.withdrawn += 1

        assertEquals(emptyList(), f.settle())
        assertEquals(0, counter.observerCount)
        assertEquals(listOf(Reason.SECURITY_CONTEXT_GONE), f.removals)
        assertEquals(emptyList(), f.errors)
    }

    /**
     * The same for the body that answers the registration: no further block of it is protected with the withdrawn
     * context, and the observation ends with the first one that cannot be, not at the next change of the resource. So it
     * does when nobody can say whether the context is in force.
     */
    @Test
    fun rfc9177Section4_5TheBodyOfARegistrationStopsWhenItsContextIsGone() = runTest {
        val qBlock = QBlockServerConfig(isEnabled = true, withMessageSecurity = true)
        val failure = IllegalStateException("the repository does not answer")
        for (asked in listOf(null, failure)) {
            val security = Toy()
            val counter = Counter { CoapResponse.content(ByteArray(3000), ContentFormat.OCTET_STREAM) }
            val f = fixture(CoapServerConfig(security = security, qBlock = qBlock)) { add(counter) }
            f.peer.send(
                f.request("counter", kid = 1) { observe(0); qBlock2(BlockOption(0, true, 2)) }.toBuilder()
                    .apply { type = CoapMessageType.NON }.build(),
            )
            val set = f.peer.drain()
            assertEquals((0L..9L).toList(), set.map { it.options.qBlock2?.number }, "MAX_PAYLOADS blocks, then a pause (RFC 9177 §7.2)")
            assertEquals(1, counter.observerCount)

            f.warnings.clear()
            security.withdrawn += 1
            security.failure = asked

            assertEquals(emptyList(), f.settle())
            assertEquals(0, counter.observerCount)
            assertEquals(listOf(if (asked == null) Reason.SECURITY_CONTEXT_GONE else Reason.FAILED), f.removals)
            assertTrue(f.warnings.first().startsWith("Could not send 2.05 Content to "), "${f.warnings}")
            assertEquals(if (asked == null) 1 else 2, f.warnings.size, "not one for each of the other 36 blocks: ${f.warnings}")
            assertEquals(emptyList(), f.errors)
        }
    }

    /** When nobody can say whether the context is in force, it does not count as one (fail closed). */
    @Test
    fun aFailingQuestionForTheContextEndsTheObservation() = runTest {
        val security = Toy()
        val counter = Counter()
        val f = fixture(CoapServerConfig(security = security)) { add(counter) }
        f.register(kid = 1)
        counter.change()
        assertEquals(CoapCode.CONTENT, f.nextAcknowledged().code)

        security.failure = IllegalStateException("the repository does not answer")
        counter.change()

        assertEquals(emptyList(), f.settle())
        assertEquals(listOf(Reason.FAILED), f.removals)
        assertEquals(1, f.errors.size, "${f.errors}")
    }

    /**
     * An observation of a resource that never changes would stay listed, and count against its peer's limit, although
     * its client may not have it any more. A recheck asks now instead of at the next change, and changes nothing for
     * others.
     */
    @Test
    fun aRecheckEndsRevokedObservationsWithoutAChange() = runTest {
        val security = Toy()
        val permitted = mutableSetOf(1, 2, 3)
        val asked = mutableListOf<SecurityIdentity?>()
        var handled = 0
        val counter = Counter(reply = { handled++; CoapResponse.content("state") })
        val f = fixture(CoapServerConfig(security = security)) {
            access = AccessPolicy { request ->
                asked += request.securityIdentity
                (request.securityIdentity as? Kid)?.kid in permitted
            }
            add(counter)
        }
        val forbidden = f.register(kid = 1).token
        f.register(kid = 2)
        val permittedStill = f.register(kid = 3).token
        asked.clear()

        f.server.recheckObservations()
        assertEquals(emptyList(), f.settle(), "nobody's right changed")
        assertEquals<List<SecurityIdentity?>>(listOf(Kid(1), Kid(2), Kid(3)), asked, "but everybody was asked for")
        assertEquals(3, counter.observerCount)

        permitted -= 1
        security.withdrawn += 2
        f.server.recheckObservations()
        val last = f.settle().single()
        assertEquals(CoapCode.FORBIDDEN, last.code)
        assertTrue(last.hasToken(forbidden))
        assertEquals(setOf(Reason.ACCESS_REVOKED, Reason.SECURITY_CONTEXT_GONE), f.removals.toSet())
        assertEquals(3, handled, "no handler ran for a recheck")

        counter.change()
        assertTrue(f.settle().single().hasToken(permittedStill), "the third observes on")
    }

    /**
     * The recheck does not wait for an outstanding notification, whose client may be gone; the ending goes after it.
     */
    @Test
    fun aRecheckRemovesAnObserverWithAnOutstandingNotification() = runTest {
        var isOpen = true
        val counter = Counter()
        val f = fixture {
            access = AccessPolicy { isOpen }
            add(counter)
        }
        f.register()
        counter.change()
        val outstanding = assertNotNull(f.peer.next())

        isOpen = false
        f.server.recheckObservations()
        testScheduler.runCurrent()
        assertEquals(0, counter.observerCount)
        f.peer.acknowledge(outstanding)

        assertEquals(CoapCode.UNAUTHORIZED, f.settle().single().code)
    }

    /**
     * A right withdrawn while the response to the registration is on its way: that response stays the first message of
     * the observation, since on a connection the client takes them in order (RFC 8323 §7.1), and the ending follows it.
     */
    @Test
    fun aRecheckBeforeTheRegistrationResponseWentOutTakesEffectAfterIt() = runTest {
        val security = Toy()
        var isOpen = true
        val counter = Counter()
        val f = fixture(CoapServerConfig(security = security)) {
            access = AccessPolicy { isOpen }
            add(counter)
        }
        val gate = CompletableDeferred<Unit>()
        security.gate = gate
        f.peer.send(f.request("counter", kid = 1) { observe(0) })
        testScheduler.runCurrent()
        assertEquals(1, counter.observerCount, "registered, and not answered yet")

        isOpen = false
        f.server.recheckObservations()
        testScheduler.runCurrent()
        assertEquals(1, counter.observerCount)
        gate.complete(Unit)

        val messages = f.settle().filter { it.isResponse }
        assertEquals(listOf(CoapCode.CONTENT, CoapCode.FORBIDDEN), messages.map { it.code })
        assertEquals(listOf(0L, null), messages.map { it.options.observe })
        assertEquals(listOf(Reason.ACCESS_REVOKED), f.removals)
    }

    /**
     * A handler that finds out about a withdrawn right may say so at once, while its own notification is being
     * prepared.
     */
    @Test
    fun aRecheckFromInsideAHandlerDoesNotDeadlock() = runTest {
        var isOpen = true
        var server: CoapServer? = null
        val counter = Counter(reply = {
            server?.recheckObservations()
            CoapResponse.content("state")
        })
        val f = fixture {
            access = AccessPolicy { isOpen }
            add(counter)
        }
        f.register()
        server = f.server
        counter.change()
        assertEquals(CoapCode.CONTENT, f.nextAcknowledged().code)
        assertNull(f.peer.next())
        assertEquals(1, counter.observerCount)

        isOpen = false
        counter.change()
        assertEquals(CoapCode.UNAUTHORIZED, f.settle().single().code)
    }

    /**
     * Message security keeps the context of an observation for as long as it lasts, so it must hear of the end of each
     * one, whatever ended it: a new registration in its place, a Reset, the removal of the resource, before and after
     * the registration was answered, and the end of the server.
     */
    @Test
    fun messageSecurityHearsOfEveryObservationAndItsEnd() = runTest {
        val security = Toy()
        val counter = Counter()
        val f = fixture(CoapServerConfig(security = security)) { add(counter) }

        val registration = f.request("counter", kid = 1) { observe(0) }
        repeat(2) {
            f.peer.send(registration.toBuilder().apply { messageId = 100 + it }.build())
            f.peer.next()
            assertEquals(1, security.observations, "registration ${it + 1} on one token")
        }
        assertEquals(2, security.announced, "the second in place of the first")
        counter.change()
        f.peer.reset(assertNotNull(f.peer.next()))
        testScheduler.runCurrent()
        assertEquals(0, security.observations, "reset")

        f.register(kid = 1)
        val gate = CompletableDeferred<Unit>()
        counter.reply = { gate.await(); CoapResponse.content("late") }
        f.peer.send(f.request("counter", kid = 2) { observe(0) })
        testScheduler.runCurrent()
        assertEquals(1, security.observations)
        f.server.root.remove("counter")
        gate.complete(Unit)
        f.settle()
        assertEquals(4, security.announced, "the last one was in the list for a moment")
        assertEquals(0, security.observations, "resource removed")

        f.server.add(Counter())
        f.register(kid = 1)
        f.register(kid = 2)
        assertEquals(2, security.observations)
        f.server.close()
        assertEquals(0, security.observations, "closed")
        assertEquals(6, security.announced)
        assertEquals(emptyList(), f.errors)
    }

    /** A hook that throws is a fault of message security, and no reason to stop serving. */
    @Test
    fun anObservationHookThatThrowsIsLoggedAndChangesNothing() = runTest {
        for (fail in listOf<() -> Nothing>({ error("a bug") }, { throwNativeError() })) {
            val security = Toy().apply { failHook = fail }
            val counter = Counter()
            val f = fixture(CoapServerConfig(security = security)) { add(counter) }
            assertEquals(0L, f.register(kid = 1).options.observe)
            counter.change()
            assertEquals(CoapCode.CONTENT, f.nextAcknowledged().code)
            f.server.root.remove("counter")
            assertEquals(CoapCode.NOT_FOUND, f.nextAcknowledged().code)
            assertEquals(List(2) { "Message security failed to take note of an observer of /counter" }, f.errors)
        }
    }
}
