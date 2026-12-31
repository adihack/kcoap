package dev.kcoap.coap.server

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessage
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.security.SecurityIdentity
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.coap.stack.Delivery
import dev.kcoap.coap.stack.DeliveryOutcome
import dev.kcoap.coap.stack.DeliveryOwner
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEvent.ObserverRemoved
import dev.kcoap.coap.stack.ExchangeKey
import dev.kcoap.coap.stack.NotificationPolicy
import dev.kcoap.coap.stack.OperationKey
import dev.kcoap.coap.stack.PeerLink
import dev.kcoap.common.asException
import dev.kcoap.common.toHex
import dev.kcoap.transport.Endpoint
import dev.kcoap.transport.PeerIdentity
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.time.Duration
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * The lists of observers of a server's resources (RFC 7641 §4.1): one entry per client endpoint and token, which
 * only requests of the message-security identity that registered it replace or cancel (ADR 0008).
 *
 * Changes take one [Mutex], never held across a suspension; events are reported after it is released.
 * Readers ([changed], [recheck], [count], [removed]) take no lock: they read a snapshot of one resource's observers,
 * replaced on every change of that resource, so notifying the observers of a resource touches only them.
 * Once [close]d, after the server stopped, it takes no new observers. It keeps at most
 * [CoapServerConfig.maxObservers], [CoapServerConfig.maxObserversPerPeer] per client endpoint and
 * [CoapServerConfig.maxObserversPerResource] per resource, and as many again of either kind that nothing verified: with
 * message security, and behind a [ForwardProxy].
 */
@OptIn(ExperimentalAtomicApi::class)
internal class ObservationRegistry(private val server: CoapServer) {
    /** What [register] did. */
    enum class Registration {
        ADDED,

        /** The server stopped. */
        CLOSED,

        /** [CoapServerConfig.maxObservers] reached. */
        TOO_MANY_OBSERVERS,

        /** [CoapServerConfig.maxObserversPerResource] reached. */
        TOO_MANY_FOR_RESOURCE,

        /** [CoapServerConfig.maxObserversPerPeer] reached. */
        TOO_MANY_FOR_PEER,

        /**
         * Another message-security identity, or none, has an entry for the endpoint and token: RFC 7641 §4.1 allows
         * one per pair, and only its own identity may replace it (ADR 0008). What a proxy observes under OSCORE has an
         * identity too, which only the server behind it knows ([mayChange]).
         */
        IDENTITY_CONFLICT,

        /** The client deregistered while the registration was still being answered ([Pending]). */
        DEREGISTERED,

        /** The connection or DTLS session of the registration ended before it was answered. */
        LINK_ENDED,

        /** The resource left the server's tree while the registration was still being answered. */
        REMOVED,

        /** The security context of the registration was withdrawn, or gave way to others, before it was answered. */
        SECURITY_CONTEXT_GONE,
    }

    /**
     * A registration being answered: from before its handler runs, as a deregistration may come any time after, until
     * it is registered or not. It is not in the list yet, so [remove] notes here that the client no longer wants it,
     * unless [onlyItsServerKnows] who sent the registration and anybody may have sent the deregistration ([mayChange]).
     */
    class Pending(val key: ExchangeKey, val identity: SecurityIdentity?, val onlyItsServerKnows: Boolean) {
        /** Under the registry's lock. */
        var isDeregistered = false
    }

    private val lock = Mutex()

    /** The registrations being answered, one per request in progress; under [lock]. */
    private val pending = ArrayList<Pending>()

    /** The one entry per client endpoint and token (RFC 7641 §4.1), of whichever identity registered it. */
    private val byKey = HashMap<ExchangeKey, ServerObservation>()

    /** How many of [byKey] there are, and how many each client endpoint has, for the bounds; under [lock]. */
    private class Share {
        private val perPeer = HashMap<Endpoint, Int>()
        var size = 0
            private set

        fun of(peer: Endpoint): Int = perPeer[peer] ?: 0

        fun add(peer: Endpoint) {
            perPeer[peer] = of(peer) + 1
            size++
        }

        fun remove(peer: Endpoint) {
            if (of(peer) > 1) perPeer[peer] = of(peer) - 1 else perPeer.remove(peer)
            size--
        }

        fun clear() {
            perPeer.clear()
            size = 0
        }
    }

    private val verified = Share()

    /**
     * With message security, the observers that nothing verified. Anyone can register them from any address, also from
     * that of a verified client, which would then get an answer without Observe and never hear of a change.
     */
    private val strangers = if (server.config.security == null) verified else Share()

    /**
     * On a proxy, the observers whose address may be forged ([ProxiedResource.isUnverified]), apart from those that
     * showed theirs for the same reason.
     */
    private val unverified = if (server.config.proxy == null) strangers else Share()
    private val shares = setOf(verified, strangers, unverified)

    private fun shareOf(observation: ServerObservation): Share =
        shareOf(observation.unprotected, observation.link, observation.resource)

    private fun shareOf(unprotected: UnprotectedRequest?, link: PeerLink, resource: ObservableResource): Share = when {
        (resource as? ProxiedResource)?.isUnverified == true -> unverified
        server.isStranger(unprotected, link) -> strangers
        else -> verified
    }

    private var isClosed = false

    /** The size of [byKey], written under [lock] and read without it by [CoapServer.stats]. */
    @Volatile
    var size: Int = 0
        private set

    /** Each resource's observers; replaced, never changed, under [lock]. */
    private val byResource = AtomicReference<Map<ObservableResource, List<ServerObservation>>>(emptyMap())

    /**
     * Adds an observer, replacing one with the same endpoint and token (RFC 7641 §4.1 MUST) and the same
     * message-security identity, unless the registry is closed or full; a replacement does not count against
     * the bounds again. The replaced one ends: nothing of its Q-Block2 body goes out any more on the token the
     * new one now uses. A registration of another identity on that endpoint and token neither replaces the entry
     * nor adds one ([Registration.IDENTITY_CONFLICT]), so a client that message security did not authenticate
     * cannot take over an authenticated one's observation, nor have notifications sent to it on its token
     * (ADR 0008). Nor is one added that the client took back while it was [answered][pending], nor one whose connection
     * or DTLS session is over ([Registration.LINK_ENDED]): it would stay until the resource next changes, and each new
     * connection of a client is a new peer, so clients that come and go would fill the lists. Nor is one of a resource
     * that was removed meanwhile, which would never hear anything ([Registration.REMOVED]), nor one whose security context
     * is gone, which would hear nothing either ([Registration.SECURITY_CONTEXT_GONE]).
     */
    suspend fun register(observation: ServerObservation, pending: Pending): Registration {
        val config = server.config
        val previous = lock.withLock {
            if (isClosed) return Registration.CLOSED
            // Under the lock that [sessionEnded] takes to look for observations, once the link says that it has ended:
            // either this sees the end, or [sessionEnded] comes later and finds the observation. Before anything is
            // replaced, since a client that is back at the same address may have registered on its next connection.
            if (observation.link.hasEnded) return Registration.LINK_ENDED
            if (pending.isDeregistered) return Registration.DEREGISTERED
            val previous = byKey[observation.key]
            val share = shareOf(observation)
            refusal(observation.key, observation.identity, observation.resource, share)?.let { return it }
            if (previous?.resource !== observation.resource &&
                observersOf(observation.resource).count { shareOf(it) === share } >= config.maxObserversPerResource
            ) {
                return Registration.TOO_MANY_FOR_RESOURCE
            }
            byKey[observation.key] = observation
            size = byKey.size
            share.add(observation.peer)
            previous?.let {
                shareOf(it).remove(it.peer)
                unindex(it)
            }
            index(observation)
            previous
        }
        observation.announce { onObservationAdded() }
        previous?.let {
            it.deactivate()
            it.announce { onObservationRemoved() }
            server.qBlockOf(it.unprotected, it.link).stop(it)
        }
        server.endpoint.report(EndpointEvent.ObserverAdded(observation.peer, observation.path))
        // Only now that [removed] finds the observation: CoapResource.remove detaches the resource first and then looks
        // here for its observers, so whichever comes second sees the other, without a lock they would share.
        if (observation.resource.root !== server.root) {
            remove(observation, ObserverRemoved.Reason.RESOURCE_REMOVED)
            return Registration.REMOVED
        }
        // Likewise for the context, now that it says that it is observed: a repository that is full keeps those.
        val isCurrent = try {
            observation.unprotected?.isCurrent() != false
        } catch (thrown: Throwable) {
            // Nobody else would remove it: a registration that was not answered gets no notification that finds out.
            withContext(NonCancellable) {
                remove(observation, ObserverRemoved.Reason.FAILED, "its context is not known")
            }
            throw thrown
        }
        if (!isCurrent) {
            remove(observation, ObserverRemoved.Reason.SECURITY_CONTEXT_GONE)
            return Registration.SECURITY_CONTEXT_GONE
        }
        return Registration.ADDED
    }

    /**
     * What of a registration on [key] by [identity] for [resource] is not the resource's: null when there is room; under
     * [lock].
     */
    private fun refusal(
        key: ExchangeKey,
        identity: SecurityIdentity?,
        resource: ObservableResource,
        share: Share,
    ): Registration? {
        val previous = byKey[key]
        return when {
            // The key includes the peer, so a replacement is the same client's and leaves its count as it is.
            previous != null -> {
                val mayReplace = mayChange(previous, identity, resource.isProtectedForAnother)
                if (mayReplace) null else Registration.IDENTITY_CONFLICT
            }
            share.size >= server.config.maxObservers -> Registration.TOO_MANY_OBSERVERS
            share.of(key.peer) >= server.config.maxObserversPerPeer -> Registration.TOO_MANY_FOR_PEER
            else -> null
        }
    }

    /**
     * What [register] would say now of a registration on [link] with [token] that message security did not verify,
     * for [resource], which nobody else observes; null when it would add it. For one that must not be answered as if it
     * were none.
     */
    suspend fun refusalNow(link: PeerLink, token: ByteArray, resource: ObservableResource): Registration? {
        val share = shareOf(unprotected = null, link, resource)
        val key = ExchangeKey(link.peer, token.toHex())
        return lock.withLock {
            if (isClosed) Registration.CLOSED else refusal(key, identity = null, resource, share)
        }
    }

    /** A registration by [peer] on [token] is about to be answered; [end] it whatever comes of it. */
    suspend fun begin(
        peer: Endpoint,
        token: ByteArray,
        identity: SecurityIdentity?,
        onlyItsServerKnows: Boolean = false,
    ): Pending =
        Pending(ExchangeKey(peer, token.toHex()), identity, onlyItsServerKnows).also { lock.withLock { pending += it } }

    /** [registration] was answered, or not. */
    suspend fun end(registration: Pending) {
        withContext(NonCancellable) { lock.withLock { pending -= registration } }
    }

    /**
     * RFC 7641 §3.6 deregistration, by a request of the registration's [identity] only: a GET with Observe 1
     * from another identity, or none, cancels nothing (ADR 0008), nor does one without protection cancel what a proxy
     * observes under OSCORE ([mayChange]). It may overtake the registration, whose handler still runs, and then keeps it
     * from being added: on a connection the client has no other way to end it, since there is no Reset (RFC 8323 §7.4).
     */
    suspend fun remove(peer: Endpoint, token: ByteArray, identity: SecurityIdentity?, reason: ObserverRemoved.Reason) {
        val key = ExchangeKey(peer, token.toHex())
        val observation = lock.withLock {
            for (registration in pending) {
                val isItsOwn = registration.key == key && registration.identity == identity
                if (isItsOwn && !registration.onlyItsServerKnows) registration.isDeregistered = true
            }
            byKey[key]?.takeIf { mayChange(it, identity, isProtectedForAnother = false) }
        } ?: return
        remove(observation, reason)
    }

    /**
     * Removes [observation], once, and reports it as [EndpointEvent.ObserverRemoved] with [reason] and [detail]. Returns
     * whether this call did: not when it was removed before, or replaced by another registration.
     */
    suspend fun remove(
        observation: ServerObservation,
        reason: ObserverRemoved.Reason,
        detail: String? = null,
    ): Boolean {
        val removed = lock.withLock {
            val registered = byKey[observation.key] === observation
            if (registered) {
                byKey.remove(observation.key)
                size = byKey.size
                shareOf(observation).remove(observation.peer)
                unindex(observation)
            }
            registered
        }
        observation.deactivate()
        // Before anything suspends: a caller cancelled in between would leave the security context in use for good.
        if (removed) observation.announce { onObservationRemoved() }
        // RFC 9177 §4.5: the rest of a Q-Block2 notification body would only be answered with Resets. After
        // deactivate, so that a body the server installs meanwhile is either stopped here or never installed.
        server.qBlockOf(observation.unprotected, observation.link).stop(observation)
        if (removed) server.endpoint.report(ObserverRemoved(observation.peer, observation.path, reason, detail))
        return removed
    }

    fun changed(resource: ObservableResource) {
        observersOf(resource).forEach { it.schedule() }
    }

    /** Every observation is asked now whether it may go on ([CoapServer.recheckObservations]). */
    fun recheck() {
        for (observers in byResource.load().values) observers.forEach { it.recheck() }
    }

    fun count(resource: ObservableResource): Int = observersOf(resource).size

    /** The observation that [peer] has with [token], or null. */
    suspend fun of(peer: Endpoint, token: ByteArray): ServerObservation? =
        lock.withLock { byKey[ExchangeKey(peer, token.toHex())] }

    /** How many observers [peer] has, for tests. */
    internal suspend fun count(peer: Endpoint): Int = lock.withLock { shares.sumOf { it.of(peer) } }

    /** RFC 7641 §3.2: a removed resource sends 4.04 to its observers and forgets them. */
    fun removed(resource: ObservableResource) {
        observersOf(resource).forEach { it.end() }
    }

    /**
     * RFC 7252 §9.1.1, RFC 8323 §7.4: observations bound to an ended DTLS session or closed connection end with it.
     * Those still being registered are not listed yet; [register] sees that their link is over.
     */
    suspend fun sessionEnded(peer: Endpoint) {
        val bound = lock.withLock { byKey.values.filter { it.peer == peer } }
        bound.forEach { remove(it, ObserverRemoved.Reason.SESSION_ENDED) }
    }

    /** The server stopped: every observer is dropped silently, and no new one is taken. */
    suspend fun close() {
        val dropped = lock.withLock {
            isClosed = true
            byResource.store(emptyMap())
            for (share in shares) share.clear()
            size = 0
            byKey.values.toList().also { byKey.clear() }
        }
        dropped.forEach {
            it.deactivate()
            it.announce { onObservationRemoved() }
        }
    }

    /**
     * Whether a request of [identity] may replace or end [observation] (ADR 0008). To a proxy all of its clients have
     * none. It cannot check who sent what is [protected for another server][isProtectedForAnother], but it sees that
     * something is and something else is not, which over UDP anybody may have sent.
     */
    private fun mayChange(
        observation: ServerObservation,
        identity: SecurityIdentity?,
        isProtectedForAnother: Boolean,
    ): Boolean {
        val isSameProtection = isProtectedForAnother == observation.resource.isProtectedForAnother
        return observation.identity == identity && (isSameProtection || observation.isFromClient)
    }

    /** Whether this is what a proxy observes under OSCORE, whose client only the server behind it knows. */
    private val ObservableResource.isProtectedForAnother: Boolean
        get() = (this as? ProxiedResource)?.request?.hasOscore == true

    private fun observersOf(resource: ObservableResource): List<ServerObservation> = byResource.load()[resource].orEmpty()

    /** Called under [lock]. */
    private fun index(observation: ServerObservation) {
        val current = byResource.load()
        byResource.store(current + (observation.resource to (current[observation.resource].orEmpty() + observation)))
    }

    /** Called under [lock]. */
    private fun unindex(observation: ServerObservation) {
        val current = byResource.load()
        val remaining = current[observation.resource].orEmpty().filter { it !== observation }
        byResource.store(if (remaining.isEmpty()) current - observation.resource else current + (observation.resource to remaining))
    }

    companion object {
        /**
         * Why a notification whose delivery ended with [outcome] removes its observer (RFC 7641 §4.5), with a
         * detail for a failure; null for an outcome that removes nothing.
         */
        fun removalFor(outcome: DeliveryOutcome): Pair<ObserverRemoved.Reason, String?>? = when (outcome) {
            DeliveryOutcome.Rejected -> ObserverRemoved.Reason.RESET to null
            DeliveryOutcome.TimedOut -> ObserverRemoved.Reason.NOT_ACKNOWLEDGED to null
            is DeliveryOutcome.Failed -> {
                val ended = outcome.cause.reason.let {
                    it == CoapException.Reason.SESSION_ENDED || it == CoapException.Reason.CONNECTION_CLOSED
                }
                val reason = if (ended) ObserverRemoved.Reason.SESSION_ENDED else ObserverRemoved.Reason.FAILED
                reason to outcome.cause.message
            }
            is DeliveryOutcome.Delivered, DeliveryOutcome.Released, DeliveryOutcome.Sent -> null
        }
    }
}

/**
 * One entry in a resource's list of observers and its notification state.
 *
 * Every notification goes on the [link] the registration came on: over datagrams to the client's endpoint, on
 * a connection on that connection (RFC 8323 §7.2), so a closed connection ends the observation with it
 * (§7.4). The latest state is kept here on every link: at most one notification is outstanding per
 * observation (RFC 7641 §4.5.1, enforced per client by the messaging layer's NSTART), and a change while one
 * is outstanding is not queued. A Confirmable notification is superseded at its next timeout (§4.5.2),
 * otherwise the latest state is sent once the outstanding one completes, so intermediate states are skipped
 * and the client eventually sees the latest (§4.5). Whether a notification goes Confirmable or
 * Non-confirmable is the link's [NotificationPolicy]: a connection has no message types and writes each one
 * as it is.
 *
 * A retransmission repeats the notification as it was, its Observe value included, although RFC 7641 §4.4 wants the value
 * that is current by then. The value stands for the state it was given to: while that is the latest, the old value
 * misleads no client (the RFC's second implementation note keeps it too), and once it is not, the notification with the
 * new state takes the retransmission's place. If that one is not ready yet, the old state must not look like the newest.
 * A new value would also need a new Partial IV under OSCORE, on a message whose copy the client drops by its Message ID.
 *
 * Changes are coalesced by the resource's [ObservableResource.changeCount], read before each run of the handler,
 * for the registration response and every notification: a change counted by then is in what the handler
 * returned, so only a change counted later sends another notification, however many coroutines notify at once.
 * A change counted while the handler runs is notified again, since the server cannot tell whether the handler
 * saw it; RFC 7641 §4.5 lets a server send a state again, never skip the latest. A change while the
 * registration's handler runs, before the observer is listed, is notified once the registration response is out.
 *
 * No notification goes out before the registration response: on reliable transports the client ignores
 * Observe values and takes notifications in the order they arrive (RFC 8323 §7.1), so the order of
 * sending is the order of freshness.
 *
 * An observation registered with Q-Block ([qBlockSize]) gets its notifications as Q-Block2 bodies
 * (RFC 9177 §4.5, [QBlockServer.notify]): its [latest] body is the one outstanding notification until it is
 * settled ([OutstandingBody.isSettled]), every block out, and a Non-confirmable body for at least
 * [CoapServerConfig.nonConfirmableNotificationInterval]. Changes meanwhile fold into the next body, and a body
 * is never replaced by a newer one while it goes out, so a resource that changes faster than its bodies go out
 * still has whole bodies reach the client. A body goes Confirmable, whatever the resource asks, to a client
 * whose address the server checks and has not verified, or no longer ([CoapServer.mustConfirmBodies]).
 *
 * A notification that a bound of the endpoint refuses (RFC 7252 §11.3: no Message ID free, no room for one more
 * message; [CoapException.Reason.IDENTIFIERS_EXHAUSTED], reported as [EndpointEvent.LimitReached]) keeps the
 * observer: the refusal says nothing about the client, and §4.5 asks only that it eventually sees the latest
 * state. That state goes once a back-off has passed ([refused]), with any change meanwhile folded into it.
 */
@OptIn(ExperimentalAtomicApi::class)
internal class ServerObservation(
    private val server: CoapServer,
    val resource: ObservableResource,
    /** The link the registration came on, where every notification goes. */
    val link: PeerLink,
    val token: ByteArray,
    /** The registration request, inner if protected; every notification is generated from it. */
    val request: CoapMessage,
    /** Protects every notification with the context of the registration (RFC 8613 §8.3). */
    val unprotected: UnprotectedRequest?,
    val identity: SecurityIdentity?,
    /** The block size the client asked for in the registration (RFC 7959 §2.6), if any. */
    val blockSize: Int?,
    val operationKey: OperationKey,
    registeredAt: Duration,
    /**
     * The handler's 2.xx response to the registration, whose Content-Format the notifications keep ([keepsFormat]): the
     * one from before a 2.03, which has none, took its place because the client named its ETag (RFC 7252 §5.10.6.2).
     */
    registered: CoapResponse,
    /**
     * For a registration that carried Q-Block1 or Q-Block2 (RFC 9177 §4.5): the most bytes a block of its
     * notification bodies takes; null for a registration without Q-Block.
     */
    val qBlockSize: Int? = null,
    /** The resource's [ObservableResource.changeCount] read before the registration's handler ran. */
    changesSeen: Long = 0,
) : DeliveryOwner {
    /** The client's endpoint. */
    val peer: Endpoint get() = link.peer

    /** What channel security authenticated about the client: the DTLS session, or TLS on the connection. */
    val peerIdentity: PeerIdentity get() = link.peerIdentity

    /** Whether what comes from [peer] is known to be from the client itself ([PeerLink.isFromPeer]). */
    val isFromClient: Boolean get() = link.isFromPeer

    /** The client endpoint and token (RFC 7641 §4.1); only requests of [identity] replace or cancel it. */
    val key: ExchangeKey = ExchangeKey(peer, token.toHex())

    /**
     * The resource's path when the client registered: a resource that was removed since does not know it any more.
     * For one behind a proxy its server ([ProxiedResource.label]).
     */
    val path: String = (resource as? ProxiedResource)?.label ?: request.options.uriPath.joinToString("/", prefix = "/")
    private val mutex = Mutex()

    @Volatile
    var isActive: Boolean = true
        private set

    /** The notification on its way. Set under [mutex], but [onOutcome] clears it without. */
    private val outstanding = AtomicReference<Delivery?>(null)

    @Volatile
    private var scheduled = false

    /**
     * The resource's [ObservableResource.changeCount] read before the handler of the latest notification, or of
     * the registration response, ran: every change counted by then is in it. Written under [mutex]; a stale read
     * outside it is older, so it only sends a notification to look again.
     */
    @Volatile
    private var notifiedChanges = changesSeen

    /** Whether a notification superseded at its next timeout never went out (RFC 7641 §4.5.2): send it again. */
    @Volatile
    private var resendDue = false

    @Volatile
    private var registrationSent = false

    /** Notifications refused in a row by a bound of the endpoint ([refused]); 0 once one went out. */
    @Volatile
    private var refusals = 0

    /** Until when a notification refused by a bound of the endpoint waits ([refused]); none waits once it passed. */
    @Volatile
    private var retryAt: Duration? = null

    /**
     * What the observation keeps of the Q-Block2 body of its latest notification, or of the registration
     * response, if it has [qBlockSize]; written under [QBlockServer]'s lock.
     */
    @Volatile
    var latest: OutstandingBody? = null

    /**
     * Whether each notification goes Confirmable (RFC 7641 §4.5, §7): interspersed Confirmable ones on a datagram
     * link, by time and by number, and more of them to a client that neither message nor channel security
     * authenticated; under [mutex].
     */
    private val policy: NotificationPolicy = link.notificationPolicy(
        registeredAt,
        isAuthenticated = identity != null || link.peerIdentity != PeerIdentity.None,
        confirmableInterval = server.config.confirmableNotificationInterval,
        maxNonConfirmable = server.config.maxNonConfirmableNotifications,
    )

    /**
     * The registration response was sent, Confirmable when [confirmable]; a separate one, its [delivery], is the
     * first outstanding notification.
     */
    suspend fun onRegistrationSent(delivery: Delivery?, confirmable: Boolean, now: Duration) {
        val changed = mutex.withLock {
            // On a multi-threaded dispatcher the ACK may already have been processed.
            outstanding.store(delivery?.takeIf { it.isOutstanding })
            if (confirmable) policy.sent(confirmable = true, now)
            registrationSent = true
            hasNews()
        }
        if (changed) schedule()
    }

    override suspend fun onOutcome(delivery: Delivery, outcome: DeliveryOutcome) {
        // §4.5: a Reset or a timed-out Confirmable notification removes the observer, and so does a failure.
        ObservationRegistry.removalFor(outcome)?.let { (reason, detail) ->
            server.observations.remove(this, reason, detail)
            return
        }
        // In one step, or this could clear the next one, which a change sends at the same time: nobody would then send
        // what that one was superseded by.
        if (!outstanding.compareAndSet(delivery, null)) return
        // A replacement that never went out, or a change while a NON held the slot: send the latest.
        if (delivery.isSuperseded) resendDue = true
        if (hasNews()) schedule()
    }

    /**
     * Arranges for a notification with the current state; calls that overlap are coalesced. A notification
     * that cannot be produced, protected or sent (a failing handler aside, which ends the observation with
     * 5.00) removes the observer instead of escaping: the security layer or its sequence-number store may
     * fail, or the notification may not fit the datagram. One that a bound of the endpoint refused does not;
     * it goes again later ([refused]).
     */
    fun schedule() {
        if (!isActive || scheduled) return
        scheduled = true
        server.endpoint.launchGuarded("notify $path", onFailure = ::failed) { notifyNow() }
    }

    /** Whether the observation is to be asked for without a change ([recheck]). */
    @Volatile
    private var recheckDue = false

    /**
     * Ends the observation if its client may not have the state any more, without waiting for the next change
     * ([CoapServer.endIfRevoked]); otherwise it goes on, and the client hears nothing of it.
     */
    fun recheck() {
        recheckDue = true
        schedule()
    }

    /** Sends a final 4.04 notification and removes the observer (RFC 7641 §3.2). */
    fun end() {
        server.endpoint.launchGuarded("send the removal notice of $path", onFailure = ::failed) {
            mutex.withLock {
                if (!isActive) return@withLock
                val notFound = CoapResponse(CoapCode.NOT_FOUND)
                server.end(this@ServerObservation, notFound, ObserverRemoved.Reason.RESOURCE_REMOVED)
            }
        }
    }

    private suspend fun failed(error: Exception) {
        scheduled = false
        server.observations.remove(this, ObserverRemoved.Reason.FAILED, "notification failed: ${error.message}")
    }

    fun deactivate() {
        isActive = false
        resource.onUnobserved()
    }

    /**
     * Tells message security, if it protects the observation, that it was added or ended. [event] does not suspend, so
     * no exception from it is a cancellation of this coroutine.
     */
    fun announce(event: UnprotectedRequest.() -> Unit) {
        try {
            unprotected?.event()
        } catch (thrown: Throwable) {
            server.log.error(thrown.asException()) { "Message security failed to take note of an observer of $path" }
        }
    }

    /**
     * The Q-Block2 [body] of this observation is settled: a change meanwhile sends the next notification
     * (RFC 9177 §4.5). Taken under [mutex], so a change that found the body outstanding is not missed.
     */
    suspend fun onBodySettled(body: OutstandingBody) {
        val changed = mutex.withLock { latest === body && hasNews() }
        if (changed) schedule()
    }

    /**
     * Whether there is something to do: a change counted after the latest handler run, one to send again, or a
     * [recheck].
     */
    private fun hasNews(): Boolean = recheckDue || resendDue || resource.changeCount != notifiedChanges

    /**
     * A bound of the endpoint refused the latest notification, or a block of its Q-Block2 body, with [error]
     * (RFC 7252 §11.3): the observer stays, and the latest state goes again once a back-off has passed (RFC 7641
     * §4.5), so a full endpoint is not asked again for every change of every observed resource. The back-off is
     * ACK_TIMEOUT, doubled with every refusal in a row up to [MAX_BACKOFF_DOUBLINGS] times. Takes no lock, since a
     * Q-Block2 block may be refused while [notifyNow] holds [mutex].
     */
    fun refused(error: CoapException) {
        resendDue = true
        val now = server.endpoint.now()
        if (retryAt?.let { now < it } == true) return
        val wait = server.endpoint.parameters.ackTimeout * (1 shl minOf(refusals, MAX_BACKOFF_DOUBLINGS))
        refusals++
        retryAt = now + wait
        server.log.debug { "Notification to $peer not sent, again in $wait: ${error.message}" }
        server.endpoint.launchGuarded("notify $path again") {
            delay(wait)
            schedule()
        }
    }

    private suspend fun notifyNow() = mutex.withLock {
        scheduled = false
        if (!isActive) return@withLock
        // Sent when the registration response is out, so that it stays the oldest state: onRegistrationSent.
        if (!registrationSent) return@withLock
        // A change that is already in the latest notification, coalesced although it started this coroutine.
        if (!hasNews()) return@withLock
        if (recheckDue) {
            // Ahead of everything a notification waits for below: a withdrawn right waits for none of it.
            recheckDue = false
            if (server.endIfRevoked(this) || !hasNews()) return@withLock
        }
        val now = server.endpoint.now()
        // A refused notification waits for its back-off; the retry then sends the latest state.
        if (retryAt?.let { now < it } == true) return@withLock
        val body = latest
        // RFC 9177 §4.5: a body is never cut short by a newer one; onBodySettled sends the latest state.
        if (body != null && !body.isSettled(now, server.config.nonConfirmableNotificationInterval)) return@withLock
        // Recorded transmissions that completed meanwhile (an outcome raced the recording) no longer count. A
        // Non-confirmable one holds the slot until onOutcome, which sends the latest state.
        val current = outstanding.load()?.takeIf { it.isOutstanding }
        if (current != null && !current.isConfirmable) return@withLock
        resendDue = false
        // RFC 9175 §2.4 item 3: a body to an address that is not verified (any more) waits for every ACK. Only a
        // resource that asks for NON may get Non-confirmable notifications; any other type it names asks for CON.
        val confirmable = (qBlockSize != null && server.mustConfirmBodies(this)) ||
            policy.nextIsConfirmable(requested = resource.notificationType != CoapMessageType.NON, now)
        val type = if (confirmable) CoapMessageType.CON else CoapMessageType.NON
        // Every change counted from here on may have come after the handler read the state, so it notifies again.
        notifiedChanges = resource.changeCount
        val refusedBefore = refusals
        try {
            val notification = server.notification(this, type)
            if (notification == null) {
                // A Q-Block2 body went out, unless its first block was refused, or the observation ended.
                if (refusals != refusedBefore) return@withLock
                if (latest !== body) policy.sent(confirmable, now)
                refusals = 0
                return@withLock
            }
            // Protecting it may take a while as well, and the observation may be over since.
            if (!isActive) return@withLock
            if (current != null && link.supersede(current, notification)) return@withLock
            // RFC 7641 §4.5.1: a Non-confirmable notification holds the client's NSTART slot this long.
            val slotHold = if (confirmable) null else server.config.nonConfirmableNotificationInterval
            // If its outcome arrives before this assignment, isOutstanding is false and the next change sends anew.
            outstanding.store(link.notify(notification, confirmable, this, slotHold))
            policy.sent(confirmable, now)
            refusals = 0
        } catch (e: CoapException) {
            if (e.reason != CoapException.Reason.IDENTIFIERS_EXHAUSTED) throw e
            refused(e)
        }
    }

    /**
     * The Content-Format of the registration's response, [NO_FORMAT] when it had none; null until a representation
     * came, as a 2.03 is none. Under [mutex].
     */
    private var format: Int? = formatOf(registered)

    /**
     * Whether [response], a 2.xx, may follow the registration's: "the Content-Format specified in a 2.xx notification
     * MUST be the same as the one used in the initial response" (RFC 7641 §4.2). A response without one is in another
     * format than any response with one. A 2.03 may always: it stands for a representation the client has (§3.2). The
     * caller holds [mutex], since the first representation after a registration answered with 2.03 decides.
     */
    fun keepsFormat(response: CoapResponse): Boolean {
        val next = formatOf(response) ?: return true
        val expected = format ?: next.also { format = it }
        return next == expected
    }

    private fun formatOf(response: CoapResponse): Int? =
        if (response.code == CoapCode.VALID) null else response.contentFormat ?: NO_FORMAT

    /** For log lines, and so without the path, which message security may have hidden on the wire. */
    override fun toString(): String = "ServerObservation($peer, token=${key.token})"

    private companion object {
        /** The back-off of a refused notification grows to ACK_TIMEOUT × 2⁵, about a minute, and no further. */
        const val MAX_BACKOFF_DOUBLINGS = 5

        /** Below every Content-Format number (RFC 7252 §12.3). */
        const val NO_FORMAT = -1
    }
}
