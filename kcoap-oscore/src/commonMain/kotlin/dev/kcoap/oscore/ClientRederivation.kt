package dev.kcoap.oscore

import dev.kcoap.coap.CoapMessage
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.transport.Endpoint
import kotlin.concurrent.Volatile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The client side of RFC 8613 Appendix B.2: a client that shares a Master Secret with one server and stores nothing.
 * After a restart of either side the two agree on fresh keys, for one more round trip of the first request.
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
 * `rfc8613_b_2`. [ServerRederivation] says what the protocol gives and what it does not: no forward secrecy, no proof
 * that a request is recent, and it needs good random numbers on both sides.
 *
 * **One object for each server**, for as long as the process runs, and one process for each Sender ID: two that use the
 * same parameters take the context away from each other with each request. A client of several servers keeps one object
 * for each, and no two of them may share the Master Secret and the IDs ([ClientContextResolver]):
 *
 * ```
 * OscoreClient({ peer, request -> servers[peer]?.contextFor(peer, request) })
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
 * a request that no server can have processed goes again, and any GET, FETCH, PUT, DELETE and iPATCH, which may run
 * twice. A POST or PATCH in a context the server had may not (ADR 0008). It ends with
 * `CoapException.Reason.UNVERIFIED_RESPONSE`, and the next request works. A block-wise body begins again unless that
 * could run a POST or PATCH twice. A body in Q-Block (RFC 9177) that was under way fails.
 *
 * With `CoapClientConfig.echoRetry` off nothing goes again: the application gets the 4.01 and repeats its request. The
 * Echo option it has is not the server's and means nothing outside kcoap-coap's client.
 *
 * **What needs a context first**, since nobody would hear of the server's 4.01:
 * - A request that wants no response (No-Response, RFC 7967) fails with a `MessageSecurityException` until a response
 *   verified. Such a request does not notice either when the server lost the context later, so a client that sends
 *   mostly those asks for a response from time to time.
 * - A Q-Block body waits for a request under way that brings the first context, for 93 seconds at most, and fails when
 *   there is none.
 *
 * **When to call [renew].** A kcoap server that lost the context begins with step 2 by itself. Another one may answer
 * nothing, or an unprotected 4.01, which ends the request with `UNVERIFIED_RESPONSE` as well. Anybody can send that, or
 * keep an answer away, so this client goes on in its context. If requests keep failing like that, [renew] makes the
 * next one start like the first.
 *
 * The [parameters][SecurityContextParameters] are needed for every run, so do not
 * [destroy][SecurityContextParameters.destroy] them before the last request. They have no ID Context, which Appendix
 * B.2 chooses: requests carry it, 25 bytes with a kcoap server.
 *
 * Thread safe: one object serves any number of requests at once.
 */
public class ClientRederivation(
    private val parameters: SecurityContextParameters,
    private val crypto: CryptoBackend,
) : ClientContextResolver {
    init {
        Rederivation.requireNoIdContext(parameters)
    }

    /**
     * What a context is to the association that derived it. [isFirst] says that it is made of R1 alone (step 1), so
     * that no server processes a request in it: the answer is response #1 (step 2).
     */
    internal class Run(val association: ClientRederivation, val isFirst: Boolean) {
        /** Whether a response verified in the context, so that the server has it (step 5). */
        @Volatile
        var isConfirmed: Boolean = false

        /** Whether the server is known to process no request in the context. */
        val isUseless: Boolean get() = isFirst && !isConfirmed
    }

    /** The [context] for the next request, if any, and how many requests are under way in first contexts. */
    private class State(val context: SecurityContext?, val underWay: Int)

    private val state = MutableStateFlow(State(context = null, underWay = 0))

    /** The context of this association, whichever [peer] and [request] are given; a first one if there is none. */
    override suspend fun contextFor(peer: Endpoint, request: CoapMessage): SecurityContext {
        while (true) {
            val context = state.value.context
            if (context != null && !context.isExhausted) return context
            // Step 1. The first of several requests decides; the others drop what they derived.
            replace(context, derive(crypto.randomBytes(Rederivation.NONCE_LENGTH), isFirst = true))
        }
    }

    /** Gives the context up, so that the next request begins with a new one. Those under way are still answered. */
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
        Rederivation.derive(parameters, idContext, isSent = true, crypto).also { it.clientRun = Run(this, isFirst) }

    /** The second context, of [r2] and the ID Context of [context], for response #1 to a request in that (step 3). */
    internal suspend fun secondContext(context: SecurityContext, r2: ByteArray): SecurityContext =
        Rederivation.derive(parameters, r2 + checkNotNull(context.idContext), isSent = false, crypto)

    /**
     * Response #1 verified, so the server does not know [context], and [r2] is its R2: the third context, of R2 || R3,
     * takes its place (step 3), unless another request was faster.
     */
    internal suspend fun lost(context: SecurityContext, r2: ByteArray) {
        if (state.value.context !== context) return
        replace(context, derive(r2 + crypto.randomBytes(Rederivation.NONCE_LENGTH), isFirst = false))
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
            "a Q-Block body cannot be the first message to a server (RFC 8613 Appendix B.2); " +
                "send a request of one message first",
        )
    }

    override fun toString(): String = "ClientRederivation(${parameters.name})"
}
