package dev.kcoap.coap.client

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.security.CacheScope
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.stack.Blockwise
import dev.kcoap.coap.stack.ClientExchange
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.OperationKey
import dev.kcoap.coap.stack.ResponseMode
import dev.kcoap.coap.stack.scope
import dev.kcoap.common.asException
import dev.kcoap.log.Logger
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.ChannelResult
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * One registration with a server (RFC 7641 §3.1), shared by every collector that observes the same
 * target resource in the same security context ([Key]), since a client MUST NOT register more than once for it.
 *
 * Notifications are ordered by §3.4 and stale ones dropped; with message security, ordering and replay
 * protection are the security layer's job (RFC 8613 §4.1.3.5.2), whose verified notifications are all
 * passed on. An unverified response, an error without message security (RFC 8613 §8.2), fails a registration
 * that has no verified answer yet with [CoapException.Reason.UNVERIFIED_RESPONSE] and is dropped afterwards, so
 * it never ends an observation or has the registration sent again with its Echo value (ADR 0008); a
 * notification whose Block2 follow-up gets only an unverified answer is dropped too, and the observation waits
 * for the next. On a reliable transport, which delivers in order, the Observe value MUST be ignored and every
 * notification is passed on (RFC 8323 §7.1). Large notifications are completed with Block2 requests
 * (RFC 7959 §2.6). A response without Observe, or a non-2.xx one, ends the observation (§3.2).
 *
 * A body that could not be downloaded, since a request for a block got no answer or an error, or the representation kept
 * changing, does not end the observation: the registration is as good as before, and a notification only says that there is a
 * newer state. The observation waits a little, then downloads the newest notification that came meanwhile, or the same
 * one again when none did, as the resource may never change again and the collectors would keep an old state
 * (RFC 7641 §1.3). [MAX_FAILED_BODIES] failures in a row do end it, with the last one, so that a dead server is noticed.
 *
 * Where the client's Q-Block (RFC 9177) applies to the server, the observation registers with Q-Block2, or
 * uploads a FETCH body in Q-Block1, and every notification body comes in Q-Block2 ([QBlockClient.observe],
 * §4.5): it is assembled per ETag and passed on once, ordered by §3.4 on its first block, or, on a protected
 * exchange, by the security layer, which takes the blocks of the freshest body in any order. Such an observation
 * keeps the token the registration was answered on, the token of the request that completed a Q-Block1
 * upload (Figure 14); one uploaded with Q-Block1 ends by forgetting that token, since its body sent again
 * with Observe 1 would need a new Request-Tag. A server that rejects Q-Block gets the RFC 7959 registration.
 *
 * Every observation ends with exactly one terminal event, [Event.Final] or [Event.Failure], whatever ends
 * it: the server, an error, or the endpoint closing, which cancels the coroutine the observation runs
 * in. Collectors therefore always complete or fail and never wait for a flow that will not emit again.
 */
@OptIn(ExperimentalAtomicApi::class)
internal class ClientObservation(
    private val client: CoapClient,
    val peer: Endpoint,
    key: Key,
    private val registration: CoapMessage,
    private val confirmable: Boolean,
    private val log: Logger,
) {
    /**
     * What is observed, and in which security scope, null when nobody tells. A collector does not join the observation of
     * another context: that one shows what the other context may see, or nothing more if the server dropped it, of
     * which its client hears nothing (RFC 8613 §8.3). For the response cache ADR 0020 says the same.
     */
    data class Key(val operation: OperationKey, val scope: CacheScope?)

    /** What later collectors find it by; [CoapClient] changes it under its lock ([CoapClient.shareIn]). */
    @Volatile
    var key: Key = key

    sealed interface Event {
        /**
         * The state of the resource, as it arrived [at] that time. It is no news when it is what the server answered
         * to [renew], and the state that everybody knows.
         */
        class Notification(val response: CoapResponse, val at: Duration, val isNews: Boolean = true) : Event

        /** The observation ended with [response], which is passed on last. */
        class Final(val response: CoapResponse) : Event

        class Failure(val cause: Throwable) : Event
    }

    private val mutableEvents = MutableSharedFlow<Event>(replay = 1, extraBufferCapacity = BUFFER, onBufferOverflow = BufferOverflow.DROP_OLDEST)
    val events: SharedFlow<Event> get() = mutableEvents

    /** The state of the resource as the server told it last; null before it did, and once the observation is over. */
    val latest: Event.Notification? get() = mutableEvents.replayCache.lastOrNull() as? Event.Notification

    /** Collectors, counted by [CoapClient] under its lock. */
    var subscribers: Int = 0

    /** On whose behalf the collectors are there, one entry for each that says so; by [CoapClient] under its lock. */
    val holders = ArrayList<Any>()

    private var job: Job? = null

    /** What ended the observation, once something did. */
    private val terminal = AtomicReference<Event?>(null)

    @Volatile
    private var exchange: ClientExchange? = null

    private enum class Phase {
        /** The registration is on its way, or was not answered yet. */
        REGISTERING,

        /** The registration was answered, with a notification or a response that ends the observation. */
        ANSWERED,

        /** The last collector left before that ([stop]). */
        ABANDONED,
    }

    /** Leaves [Phase.REGISTERING] once, so an answer and a [stop] at the same time agree on who ends the observation. */
    private val phase = AtomicReference(Phase.REGISTERING)
    private val order = NotificationOrder()

    /** Whether [renew] wants the registration sent again. */
    private val renewals = Channel<Unit>(Channel.CONFLATED)

    /** When the registration was sent last, or began, for [renew]. */
    @Volatile
    private var askedAt = client.endpoint.now()

    /** Whether the next notification answers a registration that [renew] sent; only in the observation's coroutine. */
    private var awaitsRenewal = false

    /** A deregistration that somebody else protected, with where its [answer] goes and what to do when it counted. */
    private class Ending(val request: CoapMessage, val onEnded: suspend () -> Unit) {
        val answer = CompletableDeferred<CoapMessage>()
    }

    private val endings = Channel<Ending>()

    /** The deregistration that went out and that the server did not answer yet; only in the observation's coroutine. */
    private var ending: Ending? = null

    /**
     * What the link to [peer] does: on an ordered one the Observe value is ignored (RFC 8323 §7.1), and without
     * a Reset the client must deregister, as a forgotten token ends nothing on the server (RFC 8323 §7.4).
     */
    private val capabilities = client.endpoint.capabilities(peer)

    /** What the server knows the observation by: its [token], and the context of the registration, null without one. */
    private class Registered(val token: ByteArray, val protection: ProtectedRequest?)

    /** An established observation with Q-Block (RFC 9177 §4.5); null otherwise. */
    @Volatile
    private var qBlockRegistered: Registered? = null

    /** What a registration with Q-Block went out as last, whatever came of it; null when none did. */
    @Volatile
    private var registering: Registered? = null

    /** Whether that observation ends by forgetting its token: it was registered with a Q-Block1 upload. */
    @Volatile
    private var forgetsToken = false

    /** Whether that observation already ended: with a final response, or failed and forgot its token. */
    @Volatile
    private var qBlockEnded = false

    /** What the Q-Block layer reports to this observation. */
    private val qBlockObserver = object : QBlockClient.Observer {
        // The security layer orders what it protects (RFC 8613 §4.1.3.5.2); a client with security whose resolver
        // left this registration unprotected orders it here, like the RFC 7959 path does.
        override suspend fun isFresh(value: Long, isProtected: Boolean): Boolean {
            val isFresh = capabilities.isOrdered || isProtected || order.accept(value, client.endpoint.now())
            // From the first block of a body on: one that is given up says that the resource changed all the same.
            if (isFresh) markCached()
            return isFresh
        }

        override suspend fun onRegistering(token: ByteArray, protection: ProtectedRequest?) {
            registering = Registered(token, protection)
            wentOutIn(protection.scope)
        }

        override fun onEstablished(token: ByteArray, protection: ProtectedRequest?, forgets: Boolean) {
            qBlockRegistered = Registered(token, protection)
            forgetsToken = forgets
            establish()
        }

        override suspend fun onNotification(response: CoapResponse) {
            markCached()
            mutableEvents.emit(Event.Notification(response, client.endpoint.now()))
        }
    }

    fun start() {
        val launched = client.endpoint.scope.launch(ProtectedCall()) { run() }
        job = launched
        // A coroutine launched into a closed endpoint never runs, and one the closing endpoint cancels
        // stops midway; either way the collectors get the endpoint's failure instead of waiting forever.
        launched.invokeOnCompletion {
            terminate(Event.Failure(client.endpoint.closedError()))
            // After [giveWay] a notification that was under way may have come last, which later collectors would get.
            val last = terminal.load()
            if (last != null && mutableEvents.replayCache.lastOrNull() !== last) mutableEvents.tryEmit(last)
        }
    }

    private suspend fun run() {
        try {
            val end = observe()
            markCached()
            terminate(end)
        } catch (e: CancellationException) {
            throw e
        } catch (thrown: Throwable) {
            terminate(Event.Failure(thrown.asException()))
        } finally {
            val over = CoapException("The observation is over", CoapException.Reason.RESPONSE_TIMEOUT)
            // Not only closed: who is waiting to hand one over has to hear of it.
            endings.cancel()
            ending?.answer?.completeExceptionally(over)
            withContext(NonCancellable) { client.stopSharing(this@ClientObservation) }
        }
    }

    /** Registers and passes notifications on until the observation ends; returns the terminal event. */
    private suspend fun observe(): Event {
        client.qBlock?.let { qBlock ->
            val final = try {
                qBlock.observe(peer, registration, confirmable, qBlockObserver)
            } catch (e: CoapException) {
                // Its token is forgotten, so a notification still on its way gets a Reset (RFC 7641 §3.6).
                qBlockEnded = true
                afterRejection(e)
                throw e
            }
            if (final != null) {
                qBlockEnded = true
                return Event.Final(final)
            }
        }
        val (current, first) = try {
            register()
        } catch (e: CoapException) {
            afterRejection(e)
            throw e
        }
        if (first.options.observe == null || !first.code.isSuccess) {
            // §3.1: no Observe in the response means the server does not notify; §3.2 for errors.
            current.cancel()
            markCached()
            // Without collectors there is nobody to download the rest of a large one for, now or once the last one leaves.
            if (!phase.compareAndSet(Phase.REGISTERING, Phase.ANSWERED)) return Event.Final(CoapResponse.from(first))
            return Event.Final(complete(current, first))
        }
        if (!establish()) awaitCancellation()
        if (!capabilities.isOrdered) order.accept(first.options.observe!!, client.endpoint.now())
        return passOnAll(current, first)
    }

    /**
     * Sends the registration again on its token, which replaces the server's entry (RFC 7641 §3.3.1, §4.1). For an
     * observation whose state is older than its Max-Age: the server may have restarted, or removed the client, and then
     * says nothing. The answer is the next event: a notification, or the end of the observation. Once in
     * [RENEWAL_INTERVAL] is often enough for that, however short the Max-Age is.
     */
    fun renew() {
        val now = client.endpoint.now()
        if (now - askedAt < RENEWAL_INTERVAL) return
        askedAt = now
        renewals.trySend(Unit)
    }

    private suspend fun registerAgain(current: ClientExchange): ClientExchange {
        log.debug { "Registering again" }
        awaitsRenewal = true
        return onTokenOf(current, proposal(), client.securityOf(current.protectedRequest))
    }

    /** Sends [request] on the token of [current] and returns the exchange that hears what comes on it from now on. */
    private suspend fun onTokenOf(
        current: ClientExchange,
        request: CoapMessage,
        security: ClientMessageSecurity?,
    ): ClientExchange =
        client.openExchange(peer, request, confirmable, ResponseMode.Stream, token = current.token, security = security)
            .also { exchange = it }

    /**
     * Ends the observation with [request], the deregistration that the client of a proxy protected itself, and returns
     * the whole answer to it; null when the observation is over already. The server knows the observer by its token
     * (RFC 7641 §3.6), so the request takes that over.
     *
     * Only the server can tell whether [request] is from its client. If it is, the answer is protected, and [onEnded]
     * runs before this returns it. If not, the observation goes on as if nothing had been sent.
     */
    suspend fun endWith(request: CoapMessage, onEnded: suspend () -> Unit): CoapResponse? {
        val ending = Ending(request, onEnded)
        try {
            endings.send(ending)
        } catch (_: CancellationException) {
            currentCoroutineContext().ensureActive()
            return null
        }
        val first = try {
            withTimeoutOrNull(client.requestTimeout) { ending.answer.await() }
        } finally {
            ending.answer.cancel()
        } ?: throw CoapException("No answer to a deregistration", CoapException.Reason.RESPONSE_TIMEOUT)
        return client.blockwise.complete(peer, request, first, confirmable)
    }

    /**
     * [answer] is the one to [ending]. The observation is over if it is protected; what is not says that the server
     * took the request for nobody's, and then this returns null.
     */
    private suspend fun answered(ending: Ending, current: ClientExchange, answer: CoapMessage): Next? {
        this.ending = null
        val isTaken = CoapOptions.OSCORE.number in answer.options
        if (isTaken) ending.onEnded()
        ending.answer.complete(answer)
        if (!isTaken) return null
        current.cancel()
        return Next.Ended(Event.Final(CoapResponse.from(answer)))
    }

    /** Ends the observation, whose collectors get [cause], so that there is room for another one. */
    fun giveWay(cause: CoapException) {
        terminate(Event.Failure(cause))
        job?.cancel()
    }

    /** What came next on the exchange of an established observation. */
    private sealed interface Next {
        class Fresh(val notification: CoapMessage) : Next

        /** The observation ended with [event]. */
        class Ended(val event: Event) : Next
    }

    /**
     * Passes on [first], received on [registered], and every fresher notification, whole, until the observation ends;
     * returns the terminal event.
     */
    private suspend fun passOnAll(registered: ClientExchange, first: CoapMessage): Event {
        var current = registered
        var latest = first
        var failures = 0
        while (true) {
            val failure = passOn(current, latest)
            if (failure == null) {
                failures = 0
                var next: Next? = null
                while (next == null) {
                    // One deregistration at a time, as nothing tells the answers to two apart.
                    val asked = ending?.answer?.takeIf { it.isActive }
                    val result = select {
                        current.onReceiveCatching { it }
                        renewals.onReceive {
                            current = registerAgain(current)
                            null
                        }
                        if (asked == null) {
                            endings.onReceive {
                                ending = it
                                current = onTokenOf(current, it.request, security = null)
                                null
                            }
                        } else {
                            asked.onJoin { null }
                        }
                    }
                    if (result != null) next = take(current, result)
                }
                when (next) {
                    is Next.Fresh -> latest = next.notification
                    is Next.Ended -> return next.event
                }
                continue
            }
            client.endpoint.report(EndpointEvent.PartialBodyDropped(peer, failure.message.orEmpty()))
            failures++
            log.debug { "Failure $failures of a notification's body: ${failure.message}" }
            if (failures >= MAX_FAILED_BODIES) return Event.Failure(failure)
            // A resource that changes all the time gets some time to settle, and a server that is alive no busy loop.
            delay(RETRY_DELAY * (1 shl (failures - 1)))
            while (true) {
                when (val next = queued(current) ?: break) {
                    is Next.Fresh -> latest = next.notification
                    is Next.Ended -> return next.event
                }
            }
        }
    }

    /** A fresh notification or the end of the observation, if one came already; else null. */
    private suspend fun queued(current: ClientExchange): Next? {
        while (true) {
            val result = current.tryReceive()
            if (result.isFailure && !result.isClosed) return null
            take(current, result)?.let { return it }
        }
    }

    /** What [result], received on [current], means for the observation; null for a stale notification (§3.4). */
    private suspend fun take(current: ClientExchange, result: ChannelResult<CoapMessage>): Next? {
        // A notification with an unrecognized critical option ends the exchange with BAD_RESPONSE: the
        // endpoint rejected it (RFC 7252 §5.4.1), see afterRejection for how that reaches the server.
        val notification = result.getOrNull() ?: run {
            val cause = result.exceptionOrNull() ?: CancellationException("Observation cancelled")
            afterRejection(cause)
            return Next.Ended(Event.Failure(cause))
        }
        val value = notification.options.observe
        if (value == null) {
            ending?.let { return answered(it, current, notification) }
            current.cancel()
            markCached()
            return Next.Ended(Event.Final(complete(current, notification)))
        }
        if (current.protectedRequest == null && !capabilities.isOrdered && !order.accept(value, client.endpoint.now())) {
            log.debug { "Dropped a stale notification $value (RFC 7641 §3.4)" }
            return null
        }
        return Next.Fresh(notification)
    }

    /** The whole of [last], which ended the observation on [current]. */
    private suspend fun complete(current: ClientExchange, last: CoapMessage): CoapResponse =
        client.blockwise.complete(peer, registration, last, confirmable, client.securityOf(current.protectedRequest))

    /**
     * Emits [notification] of the established observation on [current], completed with Block2 requests (RFC 7959 §2.6) in
     * the context of the registration: another one may see something else, which is not for these collectors. Returns the
     * failure of a body that may be had later: no answer to one of these requests, an error, which as the answer to a
     * request of its own is no notification and ends nothing (§3.2), or a representation that kept changing. Null otherwise, also when one of them got only an unverified answer, which ends neither the observation
     * nor reaches its collectors (ADR 0008): that notification is dropped, and the next change brings a fresh one.
     */
    private suspend fun passOn(current: ClientExchange, notification: CoapMessage): CoapException? {
        markCached()
        val security = client.securityOf(current.protectedRequest)
        val whole = try {
            when (val body = client.blockwise.fetch(peer, registration, notification, confirmable, security)) {
                is BlockwiseClient.Body.Whole -> body.response
                is BlockwiseClient.Body.Gone -> return client.blockwise.failed(body.reason)
            }
        } catch (e: CoapException) {
            when (e.reason) {
                CoapException.Reason.RESPONSE_TIMEOUT, CoapException.Reason.TRANSMISSION_TIMEOUT -> return e
                CoapException.Reason.UNVERIFIED_RESPONSE -> {
                    log.debug { "Dropped a notification whose Block2 request got an unverified ${e.response?.code}" }
                    return null
                }
                // A server that breaks the protocol or exceeds a bound does so again; a link or endpoint that is gone stays so.
                else -> throw e
            }
        }
        if (notification.code.isSuccess && !whole.isSuccess) return client.blockwise.failed("The body is gone: ${whole.code}")
        // Again, as the body may be from after the notification, and a GET may have been answered in between.
        markCached()
        val isNews = !awaitsRenewal || latest?.response?.isSameStateAs(whole) != true
        awaitsRenewal = false
        mutableEvents.emit(Event.Notification(whole, client.endpoint.now(), isNews))
        return null
    }

    /** Whether [other] says the same, but for how old it is. */
    private fun CoapResponse.isSameStateAs(other: CoapResponse): Boolean =
        code == other.code && stateOptions() == other.stateOptions() && payload.contentEquals(other.payload)

    private fun CoapResponse.stateOptions() =
        options.filter { it.number != CoapOptions.OBSERVE.number && it.number != CoapOptions.MAX_AGE.number }

    /**
     * Sends the registration, repeating it with Echo after a 4.01 challenge (RFC 9175 §2.3, [CoapClient.echoToReturn]),
     * under message security only after a verified one: an unverified answer fails the exchange before it gets here.
     */
    private suspend fun register(): Pair<ClientExchange, CoapMessage> {
        val request = proposal()
        // A server that answered the registration with Q-Block in Block2 has the client as an observer already. Over
        // UDP the next notification to that token gets a Reset. Without one the client takes the token over, which
        // updates that entry (RFC 7641 §4.1) instead of leaving it for as long as the connection lasts (RFC 8323 §7.4).
        val token = registering?.token?.takeUnless { capabilities.hasReset }
        var echo = client.keptEcho(peer, request)
        var repeats = 0
        while (true) {
            // A registration that cannot be sent leaves nothing to deregister.
            exchange = null
            val current =
                client.openExchange(peer, request, confirmable, ResponseMode.Stream, token = token, echo = echo)
            exchange = current
            wentOutIn(current.protectedRequest.scope)
            val first = client.endpoint.awaitResponse(current, client.requestTimeout)
            val asked = client.echoToReturn(current, first, repeats)
            if (asked == null || phase.load() == Phase.ABANDONED) return current to first
            current.cancel()
            echo = asked
            repeats++
        }
    }

    /**
     * The registration with the block size that the client prefers: RFC 7959 §2.6, the server cuts its notifications
     * as the registration asks. Not one with Q-Block (RFC 9177), which must not carry Block2.
     */
    private fun proposal(): CoapMessage {
        val preferred = client.config.preferredBlockSize
        if (preferred == null || registration.payloadSize != 0) return registration
        if (CoapOptions.BLOCK2.number in registration.options) return registration
        return registration.toBuilder().options { block2(Blockwise.block(0, false, preferred)) }.build()
    }

    /**
     * The registration went out in [scope], null when nobody tells. That is another one than the collectors looked up
     * ([Key]) when the context changed in between, as it does when the registration itself brings a new one (RFC 8613
     * Appendix B.2). From then on those join this observation who would go out in [scope] as well.
     */
    private suspend fun wentOutIn(scope: CacheScope?) {
        if (key.scope != null && scope != null && scope !== key.scope) client.shareIn(this, scope)
    }

    /**
     * The server said that the resource changed: before a collector hears of it, what the client's cache keeps of it stops
     * being served, so that a GET made on a notification never gets an older state (RFC 7641 §3.3.1).
     */
    private suspend fun markCached() {
        client.caching?.notified(peer, registration)
    }

    /** Emits the terminal event, once; the buffer drops the oldest events, so this never suspends or fails. */
    private fun terminate(event: Event) {
        if (terminal.compareAndSet(null, event)) mutableEvents.tryEmit(event)
    }

    /**
     * The endpoint rejected a response to the registration (RFC 7252 §5.4.1) when [cause] is
     * [CoapException.Reason.BAD_RESPONSE], which ended the exchange, or took one it could not verify
     * ([CoapException.Reason.UNVERIFIED_RESPONSE], ADR 0008) in place of the server's answer, or got none in time
     * ([CoapException.Reason.RESPONSE_TIMEOUT]), which may still be on its way, or not the whole body of the first
     * notification ([CoapException.Reason.BLOCKWISE_FAILED], with Q-Block). Over UDP the
     * endpoint's Reset ends the observation on the server (RFC 7641 §3.6), or a later notification gets one,
     * its token being forgotten. A reliable transport has no Reset, so there the client MUST deregister
     * (RFC 8323 §7.4), or the server notifies for as long as the connection lasts; it does so at once, whatever
     * the collectors do. A rejected registration response may have registered the client as well, and so may
     * the server's answer that an unverified error from a party on the path came ahead of, or that comes too late; a
     * deregistration that finds no observer is an ordinary GET, so it deregisters after those too.
     */
    private fun afterRejection(cause: Throwable) {
        if (capabilities.hasReset || cause !is CoapException || cause.reason !in DEREGISTERING_FAILURES) return
        val rejected = qBlockRegistered
            ?: exchange?.let { Registered(it.token, it.protectedRequest) }
            ?: registering
            ?: return
        log.debug { "Deregistering after a rejected response (RFC 8323 §7.4)" }
        client.endpoint.launchGuarded("deregister a rejected observation") {
            withContext(NonCancellable) { deregister(rejected) }
        }
    }

    /**
     * The server answered the registration with a notification. False when the last collector left before: on a link
     * without Reset [stop] left it to this to end the observation, and has cancelled this coroutine on any other.
     */
    private fun establish(): Boolean {
        if (phase.compareAndSet(Phase.REGISTERING, Phase.ANSWERED)) return true
        if (!capabilities.hasReset) end()
        return false
    }

    /**
     * The last collector left. On a link without Reset a registration that was not answered yet goes on alone until it
     * is, for as long as requests wait, and ends then: the client must deregister (RFC 8323 §7.4), and before the
     * server added the observer there may be nothing to deregister, so the token is kept until its answer came.
     */
    fun stop() {
        val isAbandoned = phase.compareAndSet(Phase.REGISTERING, Phase.ABANDONED)
        if (!isAbandoned || capabilities.hasReset) end()
    }

    /**
     * Stops the observation, and deregisters if it was established (§3.6). On a reliable transport the client MUST
     * deregister (RFC 8323 §7.4), since there is no Reset to answer the next notification with, so
     * [ObserveCancellation.FORGET] does not apply there. An exchange that ended already needs nothing: the server
     * ended the observation, or [afterRejection] deregistered.
     */
    private fun end() {
        val job = job
        job?.cancel()
        client.endpoint.launchGuarded("deregister an observation") {
            withContext(NonCancellable) {
                // It may be opening an exchange at this moment, which only it can tell. With Q-Block its transfer forgets
                // every token as it ends; the deregistration then takes the token over.
                job?.join()
                val qBlockRegistered = qBlockRegistered
                if (qBlockRegistered == null) {
                    exchange?.let { end(it) }
                    return@withContext
                }
                val forget = (client.config.observeCancellation == ObserveCancellation.FORGET || forgetsToken) && capabilities.hasReset
                if (!forget && !qBlockEnded) deregister(qBlockRegistered)
            }
        }
    }

    private suspend fun end(current: ClientExchange) {
        // Only who protected a registration can make a deregistration that the server takes (RFC 8613 §4.1.3.5.1).
        val isForwarded = CoapOptions.OSCORE.number in registration.options
        val forget = capabilities.hasReset &&
            (isForwarded || client.config.observeCancellation == ObserveCancellation.FORGET)
        // Over UDP one that was not answered yet is forgotten: its next notification gets a Reset (§3.6).
        val isUnanswered = capabilities.hasReset && phase.load() != Phase.ANSWERED
        if (isUnanswered || forget || !current.isOpen) {
            current.cancel()
        } else {
            deregister(Registered(current.token, current.protectedRequest))
        }
    }

    /**
     * §3.6: the registration with Observe 1, which takes the token over from the observation. It has the options of the
     * registration, as §3.6 asks, and its body if that fits: one uploaded in blocks may not. It goes out as the
     * registration did, in its context or without one: the server ends an observation only for the identity that made it
     * (ADR 0008), and message security may use another context by now.
     */
    private suspend fun deregister(registered: Registered) {
        val whole = registration.toBuilder().options { observe(1) }.build()
        val security = client.securityOf(registered.protection, isLast = true)
        suspend fun open(request: CoapMessage) = client.openExchange(
            peer, request, confirmable, ResponseMode.Single, token = registered.token, security = security,
        )
        try {
            val exchange = try {
                open(whole)
            } catch (e: CoapException) {
                if (e.reason != CoapException.Reason.MESSAGE_TOO_LARGE || whole.payloadSize == 0) throw e
                open(whole.toBuilder().apply { payload = ByteArray(0) }.build())
            }
            client.endpoint.awaitResponse(exchange, client.requestTimeout)
        } catch (thrown: Throwable) {
            val e = thrown.asException()
            log.debug { "Deregistration got no response: ${e.message}" }
        }
    }

    private companion object {
        const val BUFFER = 64

        /** How many bodies in a row may fail before the observation ends. */
        const val MAX_FAILED_BODIES = 5

        /** The pause after the first failed body, doubled with each further one. */
        val RETRY_DELAY = 1.seconds

        /** The least time between two registrations that [renew] asks for. */
        val RENEWAL_INTERVAL = 1.minutes

        /** The failures of a registration after which the server may still have the client as an observer. */
        val DEREGISTERING_FAILURES = setOf(
            CoapException.Reason.BAD_RESPONSE,
            CoapException.Reason.UNVERIFIED_RESPONSE,
            CoapException.Reason.RESPONSE_TIMEOUT,
            CoapException.Reason.BLOCKWISE_FAILED,
        )
    }
}
