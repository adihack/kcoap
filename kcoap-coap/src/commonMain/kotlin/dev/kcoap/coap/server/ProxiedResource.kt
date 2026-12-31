package dev.kcoap.coap.server

import dev.kcoap.coap.CoapOptions
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.client.ClientObservation
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.Volatile
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.time.Duration
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job

/**
 * What one request to a [ForwardProxy] asks for, as a resource of the server that nobody can find: so the server's
 * block-wise transfer, separate responses, observers and limits do for a forwarded request what they do for every
 * other, and [ForwardProxying] only has to answer it.
 *
 * With Observe it lives as long as the client's observation. Then it keeps the last notification of the server
 * ([latest]), from which the client gets its own.
 */
@OptIn(ExperimentalAtomicApi::class)
internal class ProxiedResource(
    private val proxying: ForwardProxying,
    /** What the policy is asked about, for the request and again for each notification. */
    val request: ProxyRequest,
    /** The Hop-Limit the request goes on with. */
    val hopLimit: Int,
    /** Whether the request may have a forged source address. */
    val isUnverified: Boolean,
    root: CoapResource,
) : ObservableResource(NAME) {
    init {
        hideBelow(root)
    }

    /** The state of the resource at the server, or what ended the observation, as it arrived [at] that time. */
    private class Held(val response: CoapResponse, val at: Duration)

    /** The proxy's observation and what brings its events here. */
    class Subscription(val observation: ClientObservation, val collector: Job)

    @Volatile
    private var latest: Held? = null

    private val subscription = AtomicReference<Subscription?>(null)

    /** Whether nothing follows [latest]: the server ended the observation, or it failed. */
    @Volatile
    var hasEnded: Boolean = false
        private set

    /** Completes with the first event, which is no news to a client that is still being answered. */
    val first = CompletableDeferred<Unit>()

    /** Where the request went, for asking the policy again. */
    @Volatile
    var destination: Endpoint.Udp? = null

    /** Whether something was sent for the request, which the server may have acted on. */
    @Volatile
    var wentOut: Boolean = false

    /** Waits to ask the client again whether it still observes this ([ForwardProxying.settle]). */
    val question = AtomicReference<Job?>(null)

    /** Whom it counts for in the proxy's limits. */
    val client: ProxyClient = ProxyClient.of(request.peer, isUnverified)

    /** The proxy's observation that the client gets its notifications from; null without one. */
    val observation: ClientObservation? get() = subscription.load()?.observation

    /**
     * Whether the client becomes an observer. True until the server says otherwise, as the server asks before the
     * handler.
     */
    @Volatile
    override var isObservable: Boolean = true

    /**
     * The server that is observed, for events: those have no text of the client in them but what the policy permits.
     */
    val label: String = request.target.authorityText

    override suspend fun handle(context: RequestContext): CoapResponse =
        if (context.isNotification) current(proxying.now()) else proxying.forward(this, context)

    /**
     * One counter for everything a proxy sends, as a client may use its token for another target next (RFC 7641 §4.4).
     */
    override fun nextSequence(): Long = proxying.nextSequence()

    /** What the client gets of [latest], whose Max-Age counts since it arrived (RFC 7641 §5, RFC 7252 §5.10.5). */
    fun current(now: Duration): CoapResponse {
        val held = checkNotNull(latest) { "Nothing arrived yet" }
        val age = (now - held.at).inWholeSeconds
        // The Max-Age outside an OSCORE message is not the one of its content (RFC 8613 §4.1.3.1).
        if (age <= 0 || !held.response.isSuccess || CoapOptions.OSCORE.number in held.response.options) {
            return held.response
        }
        val left = maxOf(0L, held.response.options.maxAge - age)
        return held.response.withOptions { maxAge(left) }
    }

    /**
     * What a client gets in place of [answer] when it did not become an observer after all. A plain one can do without
     * (RFC 7641 §4.1), but one that reads "observed" inside an OSCORE message would wait for ever.
     */
    fun unobserved(answer: CoapResponse): CoapResponse = if (request.hasOscore) proxying.busy() else answer

    /**
     * Takes [response], which arrived [at] that time, for the latest; with [isLast] nothing follows. The client is
     * told if it [is news][isNews].
     */
    fun update(response: CoapResponse, at: Duration, isLast: Boolean, isNews: Boolean = true) {
        latest = Held(response, at)
        if (isLast) hasEnded = true
        if (!first.complete(Unit) && isNews) notifyObservers()
    }

    fun follow(subscription: Subscription) {
        this.subscription.store(subscription)
    }

    /** No client observes this resource, or none does any more: the proxy's share in the observation ends too. */
    override fun onUnobserved() {
        question.exchange(null)?.cancel()
        val current = subscription.exchange(null) ?: return
        current.collector.cancel()
        proxying.leave(current.observation, client)
    }

    companion object {
        const val NAME = "proxied"
    }
}
