package dev.kcoap.oscore

import dev.kcoap.coap.CoapMessage
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.update
import kotlin.time.TimeMark
import kotlin.time.TimeSource
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The client side of RFC 8613 Appendix B.2: a client that shares a Master Secret with one server and stores nothing.
 * After a restart of either side the two agree on fresh keys, for one more round trip of a request.
 *
 * ```
 * val server = ClientRederivation(
 *     SecurityContextParameters(masterSecret, senderId = byteArrayOf(0), recipientId = byteArrayOf(1)),
 *     crypto,
 * )
 * val client = CoapClient(transport, scope, CoapClientConfig { security = OscoreClient(server) })
 * ```
 *
 * The other side is a [ServerRederivation], or another implementation of Appendix B.2, such as libcoap with
 * `rfc8613_b_2` (see below for the difference). [ServerRederivation] says what the protocol gives and what it does not:
 * no forward secrecy, no proof that a request is recent, and it needs good random numbers on both sides.
 *
 * **One object for each server**, for as long as the process runs, and one process for each Sender ID: two that use the
 * same parameters take the context away from each other with each request. A client of several servers keeps one object
 * for each, and no two of them may share the Master Secret and the IDs ([ClientContextResolver]):
 *
 * ```
 * OscoreClient({ peer, request -> servers[peer]?.contextFor(peer, request) })
 * ```
 *
 * Behind a proxy (`CoapClientConfig.proxy`) the peer is the proxy for all of them. The objects are kept by the URIs of
 * the servers then, such as `CoapUri.parse("coap://192.0.2.1")`:
 *
 * ```
 * OscoreClient({ proxy, request -> servers[request.proxiedOrigin(proxy)]?.contextFor(proxy, request) })
 * ```
 *
 * **What happens.** The first request goes out under keys made of a random string, and the server answers it with a
 * protected 4.01 and a random string of its own instead of processing it. The client makes its context of these and
 * another string, and kcoap-coap's client sends the request again in that, without its caller noticing. Requests that
 * went out together do this each for itself and end in one context. The same happens whenever a server answers that it
 * lost the context: that answer verifies, so nobody else can cause it.
 *
 * **What is sent again.** Such an answer means that the server does not know the context now, not that it never
 * processed the request: somebody on the path may have held its response back, waited for a restart and sent a copy. So
 * any GET, FETCH, PUT, DELETE and iPATCH goes again, which may run twice, and a first request whatever its method: a
 * server that follows step 2 of Appendix B.2 never processes that. A POST or PATCH in a context the server had may not
 * go again (ADR 0008). It ends with `CoapException.Reason.UNVERIFIED_RESPONSE`, and the next request works. A
 * block-wise body begins again unless that could run a POST or PATCH twice. A body in Q-Block (RFC 9177) that was under
 * way fails.
 *
 * With `CoapClientConfig.echoRetry` off nothing goes again: the application gets the 4.01 and repeats its request, within
 * 45 seconds, since a later one is a first request again. The Echo option in the 4.01 is not the server's and means
 * nothing outside kcoap-coap's client.
 *
 * **What needs a context first:**
 * - A request that wants no response (No-Response, RFC 7967) fails with a `MessageSecurityException` until the server
 *   answered another one. Nor does it notice later that the server lost the context, except for a Confirmable one over
 *   UDP to a server that answers within a second, so that its ACK brings the 4.01. Non-confirmable ones, all of them on
 *   a connection, and those through a proxy that waits longer than that for the server, are lost without a sign. So a
 *   client that sends mostly those asks for a response from time to time.
 * - The messages of a Q-Block body do not wait for each other. It waits for a request under way that brings the first
 *   context, for 93 seconds at most, and without one kcoap-coap's client sends it in RFC 7959 blocks instead.
 *
 * **Observations end with their context**, and no message says so: `observe` goes on waiting. That happens when the
 * server restarted, and as soon as another context is in use here, because the server lost the one before or for
 * [renew]. The application does not hear of a new context either. One that must not miss a change observes again at
 * intervals, as "Observing for good" in kcoap's client and server guide shows.
 *
 * **When a server does not answer with an R2.** One that lost the context may take a request for request #1 only when
 * its ID Context is wrapped in a CBOR byte string, which is what step 1 says, while established contexts name
 * themselves without. libcoap does so. It answers other requests with an unprotected 4.00 or not at all, which fails
 * the request (`UNVERIFIED_RESPONSE`, or a timeout). This client wraps the ID again in the next request, and that one
 * brings the new context, as after a restart of a kcoap server. If nothing that verifies answers that one either, the
 * next has the bare ID again, for a server that has the context and knows it by that. The client does not give its
 * context up, since anybody can send an unprotected error or keep an answer away. If requests keep failing like that,
 * [renew] makes the next one start like the first. libcoap's server expects that once from an address and port, so with
 * it take a new `CoapClient` as well.
 *
 * The [parameters][SecurityContextParameters] are needed for every run, so do not
 * [destroy][SecurityContextParameters.destroy] them before the last request. They have no ID Context, which Appendix
 * B.2 chooses: requests carry it, 25 bytes with a kcoap server.
 *
 * Thread safe: one object serves any number of requests at once.
 *
 * @param timeSource the clock for how long an R2 is used. One that stands still while the device sleeps, as a monotonic
 *   one on Android does, may cost one POST or PATCH more after a restart of the server.
 */
@OptIn(ExperimentalAtomicApi::class)
public class ClientRederivation(
    private val parameters: SecurityContextParameters,
    private val crypto: CryptoBackend,
    private val timeSource: TimeSource = TimeSource.Monotonic,
) : ClientContextResolver {
    init {
        Rederivation.requireNoIdContext(parameters)
    }

    /**
     * What a context is to the association that derived it. [isFirst] says that it is made of R1 alone (step 1), so
     * that no server processes a request in it: the answer is response #1 (step 2).
     */
    internal class Run(
        val association: ClientRederivation,
        private val isFirst: Boolean,
        private val derived: TimeMark,
    ) {
        /**
         * What a request goes out with, both values of the same moment: how many [answers] verified in the context, and
         * whether the ID is [wrapped][isWrapped].
         *
         * It is wrapped in a CBOR byte string while the protocol runs, and later after a request with the bare ID that
         * nobody answered so that it verified. The server may have lost the context then, and one may know request #1 by
         * the wrapping only. Another one that has it may know it by the bare ID only, so after a wrapped ID without an
         * answer the bare one is next.
         */
        class Form(val answers: Long, val isWrapped: Boolean)

        private val current = AtomicReference(Form(answers = 0, isWrapped = true))

        /** For the next request, which passes it to [ended]. */
        val form: Form get() = current.load()

        /** Whether a response verified in the context, so that the server has it (step 5). */
        val isConfirmed: Boolean get() = form.answers > 0

        /** Whether the server is known to process no request in the context. */
        val isUseless: Boolean get() = isFirst && !isConfirmed

        /** Whether the context is of an R2 || R3 whose R2 the server may not take any more, and did not take yet. */
        val isUntaken: Boolean get() = !isFirst && !isConfirmed

        /** Whether that R2 may be too old for another request (Appendix B.2.1), which would get another R2 then. */
        val isStale: Boolean get() = isUntaken && derived.elapsedNow() >= Rederivation.MAX_TRANSMIT_SPAN

        /** A response verified in the context. */
        fun answered(): Unit = current.update { Form(it.answers + 1, isWrapped = false) }

        /** A request ended that wanted a response. It went out as [sent]. */
        fun ended(sent: Form): Unit = current.update {
            if (it.answers > 0 && it.answers == sent.answers) Form(it.answers, !sent.isWrapped) else it
        }
    }

    /** The [context] for the next request, if any, and how many requests are under way in first contexts. */
    private class State(val context: SecurityContext?, val underWay: Int)

    private val state = MutableStateFlow(State(context = null, underWay = 0))

    /** The context of this association, whichever [peer] and [request] are given; a first one if there is none. */
    override suspend fun contextFor(peer: Endpoint, request: CoapMessage): SecurityContext {
        while (true) {
            val context = state.value.context
            if (context != null && !context.isExhausted && context.clientRun?.isStale != true) return context
            // Step 1. The first of several requests decides; the others drop what they derived.
            replace(context, derive(crypto.randomBytes(Rederivation.NONCE_LENGTH), isFirst = true))
        }
    }

    /**
     * Gives the context up, so that the next request begins with a new one. Requests of one message that are under way
     * are still answered. A body in blocks begins again or fails, as after a restart of the server, and observations
     * end.
     */
    public fun renew() {
        replace(state.value.context, null)
    }

    /** Puts [after] in the place of [before], unless another one is there by now. */
    private fun replace(before: SecurityContext?, after: SecurityContext?) {
        while (true) {
            val now = state.value
            if (now.context !== before) return
            if (state.compareAndSet(now, State(after, now.underWay))) break
        }
        before?.isGivenUp = true
    }

    private suspend fun derive(idContext: ByteArray, isFirst: Boolean): SecurityContext =
        Rederivation.derive(parameters, idContext, isSent = true, crypto)
            .also { it.clientRun = Run(this, isFirst, timeSource.markNow()) }

    /** The second context, of [r2] and the ID Context of [context], for response #1 to a request in that (step 3). */
    internal suspend fun secondContext(context: SecurityContext, r2: ByteArray): SecurityContext =
        Rederivation.derive(parameters, r2 + checkNotNull(context.idContext), isSent = false, crypto)

    /**
     * Response #1 verified, so the server does not know [context], and [r2] is its R2: the third context, of R2 || R3,
     * takes its place (step 3), unless another request was faster. [isSentAgain] says whether a request follows at
     * once.
     */
    internal suspend fun lost(context: SecurityContext, r2: ByteArray, isSentAgain: Boolean) {
        if (state.value.context !== context) return
        // An R2 that nobody uses at once ran out before, maybe because the clock here stood still, and may again. In a
        // first context the next request goes again whatever its method, so that does not go on for ever.
        val isTooSlow = !isSentAgain && context.clientRun?.isUntaken == true
        val r3 = crypto.randomBytes(Rederivation.NONCE_LENGTH)
        replace(context, if (isTooSlow) null else derive(r2 + r3, isFirst = false))
    }

    /** A request in a first context goes out; [ended] follows. */
    internal fun started(): Unit = state.update { State(it.context, it.underWay + 1) }

    internal fun ended(): Unit = state.update { State(it.context, it.underWay - 1) }

    /**
     * Whether the server can verify a body whose messages do not wait for each other. Any of them may be request #2,
     * but none may be request #1. With [mayWait] it waits for a request under way that will bring the context, but not
     * for ever: a decorator may not pass on that it [ended].
     */
    internal suspend fun isReadyForBody(mayWait: Boolean): Boolean {
        fun State.isReady() = context?.clientRun?.isUseless == false
        if (state.value.isReady()) return true
        if (!mayWait) return false
        val decided = withTimeoutOrNull(Rederivation.MAX_TRANSMIT_WAIT) {
            state.first { it.isReady() || it.underWay == 0 }
        }
        if (decided?.isReady() == true) return true
        throw OscoreException(
            OscoreError.CONTEXT_NOT_FOUND,
            "a Q-Block body cannot be the first message to a server (RFC 8613 Appendix B.2)",
        )
    }

    override fun toString(): String = "ClientRederivation(${parameters.name})"
}
