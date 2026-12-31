package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.common.KcoapException
import dev.kcoap.common.asException
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.edhoc.ConnectionIdentifier
import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocException
import dev.kcoap.edhoc.EdhocInitiator
import dev.kcoap.edhoc.EdhocInitiatorConfig
import dev.kcoap.edhoc.EdhocPeerErrorException
import dev.kcoap.edhoc.EdhocSession
import dev.kcoap.log.LogTags
import dev.kcoap.log.LoggerFactory
import dev.kcoap.oscore.EphemeralSequenceNumberStore
import dev.kcoap.oscore.OscoreClient
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.oscore.SequenceNumberStore
import kotlin.coroutines.cancellation.CancellationException
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The client (EDHOC Initiator) side of EDHOC over CoAP, forward message flow (RFC 9528 Appendix A.2.1).
 *
 * It speaks the application model of kcoap-coap-message and is independent of the endpoint: [exchange] sends
 * one [CoapRequest] to the EDHOC resource [path] of [server] and returns its [CoapResponse], so a
 * [CoapClient] (`client::request`, which [over] wires), another carrier or a test double can carry it.
 *
 * ```
 * val handshake = EdhocClientHandshake.over(client, CoapUri.parse("coap://192.0.2.1"), config, crypto)
 *
 * // Three messages, then OSCORE:
 * val session = handshake.run()
 * val security = OscoreClient(session.oscore)
 *
 * // Or two round trips in total, message_3 riding on the first OSCORE request (RFC 9668):
 * val (session, security) = handshake.runCombined()
 * ```
 *
 * Cipher suite negotiation (RFC 9528 §6.3) is handled: when the server answers message_1 with error
 * code 2 naming a suite the Initiator supports, message_1 is sent again with that suite. The suites of
 * [config] are narrowed to those [crypto] runs on the first run, and [config] keeps the answer for every
 * later one (docs/adr/0001-crypto-capabilities.md).
 *
 * Every run fails with an [EdhocException]: an [EdhocPeerErrorException] when the server
 * answered with an EDHOC error, an [EdhocTransferException] when it answered with something that is not
 * EDHOC, and the exception itself when a step of this side failed. When the OSCORE context cannot be derived
 * at the end (RFC 9528 Appendix A.1) because [sequenceStore] or [crypto] threw, the run fails with an
 * `EdhocException` of error code 1. Its cause is the `OscoreException` of [SecurityContext.derive], whose own cause is
 * what they threw. Whatever [exchange] throws, such as kcoap-coap's `CoapException` for a request that got no
 * response, passes through as it is. A run that fails or
 * is cancelled at any step wipes what it holds (RFC 9528 §9.8): the Initiator's ephemeral key X while it waits
 * for message_2, PRK_4e3m and the session's PRK_out and PRK_exporter once message_3 is out. A run that succeeds wipes
 * them too, the last two unless [keepsSessionKeys] is set.
 *
 * When this side is what fails after message_2 arrived, because message_2 or message_4 does not verify or the context
 * cannot be derived before message_3 is out, the server gets the EDHOC error message (RFC 9528 §5.3.3, §5.5.3), so it
 * can free the session at once. That is best effort: the run waits at most 5 s for it and then fails with its own
 * exception, whatever became of the message. Nothing is sent in reply to an error message, nor when the run is
 * cancelled.
 *
 * Thread safe: a handshake object keeps nothing between runs but its parameters, so it can run again, and several
 * times at once; every run is a session of its own.
 *
 * [run] and [runCombined] list [KcoapException], the root of both, and `CancellationException` in `@Throws`, so on
 * Apple platforms Swift catches a failed handshake as an `NSError`, with the Kotlin exception in its `userInfo`
 * under `"KotlinException"`.
 *
 * @param server the scheme, host and port of the server; its path and query are not used.
 * @param path the EDHOC resource on [server], `.well-known/edhoc` (RFC 9528 §10.7) unless the server
 *   mounts it elsewhere, as discovery with resource type `core.edhoc` tells.
 * @param loggerFactory where the handshake's logger comes from, under [LogTags.EDHOC].
 * @param sequenceStore holds the Sender Sequence Numbers of the contexts this handshake derives. By default
 *   (null) each context gets its own [EphemeralSequenceNumberStore], which fits EDHOC, whose keys are new
 *   with every session, and goes away with the context. Pass a durable store to resume a context after a
 *   restart, as [oscoreParameters] describes. The store keeps one limit per context name, "sid=C_R,rid=C_I"
 *   ([dev.kcoap.oscore.SecurityContextParameters.name]), and those names are not unique across servers:
 *   each server chooses its C_R on its own, and C_I is unique among the contexts in [contexts] only, not
 *   among those of an earlier start. Of two live contexts with one name in one store, one soon fails, since the
 *   other's limit would lead to AEAD nonce reuse after a restore (RFC 8613 Appendix B.1.1). So give every server its
 *   own durable store, or a store that puts a name of the server in front of the context names (and restore with the
 *   same one).
 * @param contexts the contexts of this client. The handshake chooses a C_I that is not the Recipient ID of another one
 *   (RFC 9668 §4.1.1) and adds its own; share it between all handshakes of the client. Without it (null) the
 *   [EdhocInitiatorConfig.connectionIdentifiers] of [config] have to see to that; [over] takes that of the client's
 *   [PeerSecurity].
 * @param keepsSessionKeys whether the [EdhocOscoreSession.edhoc] of a run that succeeds keeps PRK_out and PRK_exporter,
 *   for keys from its exporter or [EdhocSession.keyUpdate]. The caller calls [EdhocSession.destroy] then when it needs no
 *   more of them. By default the run does that before it returns, since the OSCORE keys could be derived again from them
 *   (RFC 9528 §9.8).
 * @param exchange sends one request and returns its response.
 */
public class EdhocClientHandshake(
    private val config: EdhocInitiatorConfig,
    private val crypto: CryptoBackend,
    server: CoapUri,
    path: String = EdhocOverCoap.WELL_KNOWN_PATH,
    private val loggerFactory: LoggerFactory = LoggerFactory.Global,
    private val sequenceStore: SequenceNumberStore? = null,
    private val contexts: ClientContexts? = null,
    private val keepsSessionKeys: Boolean = false,
    private val exchange: suspend (CoapRequest) -> CoapResponse,
) {
    private val log = loggerFactory.logger(LogTags.EDHOC).child("client")

    /** The EDHOC resource: [server] with [path] for its own. */
    private val resource = CoapUri(server.scheme, server.host, server.port, path.split('/').filter { it.isNotEmpty() })

    /** Test hook: sees the Initiator of every run as it is created. */
    internal var onInitiator: (EdhocInitiator) -> Unit = {}

    /** The sequential flow: message_1 to message_3 (and message_4 when [expectMessage4]). */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun run(expectMessage4: Boolean = false): EdhocOscoreSession = wipingOnFailure { initiator, ownId ->
        exchangeMessages1And2(initiator)
        val (message3, session) = initiator.createMessage3()
        val response = exchange(EdhocOverCoap.continuationRequest(resource, session.peerConnectionIdentifier, message3))
        checkResponse(response, "message_3")
        if (expectMessage4) {
            initiator.processMessage4(response.payload)
        } else if (response.code != CoapCode.CHANGED) {
            // The server rejected message_3 with an EDHOC error message (RFC 9528 Appendix A.2.3).
            throw EdhocPeerErrorException(EdhocError.decode(response.payload))
        }
        initiator.complete()
        establish(session, deriveContext(session, ownId, isMessage2Answered = true))
    }

    /**
     * The RFC 9668 flow: message_1 and message_2 are exchanged here; message_3 is held back and sent
     * with the first request protected by the returned [CombinedHandshake.security]. When it does not fit there, or
     * that request gets no verified answer, `security` sends message_3 through this handshake's `exchange` instead,
     * before the request ([CombinedRequestSecurity]). So a client of its own for the handshake stays open until
     * [CombinedRequestSecurity.isMessage3Pending] is false.
     *
     * The server learns who this client is from message_3 only. One that refuses its credential therefore fails that first
     * request, with a `CoapException` of reason `UNVERIFIED_RESPONSE` whose `response` carries the EDHOC error
     * ([EdhocError.decode]), and not this call.
     */
    @Throws(KcoapException::class, CancellationException::class)
    public suspend fun runCombined(): CombinedHandshake = wipingOnFailure { initiator, ownId ->
        exchangeMessages1And2(initiator)
        val (message3, session) = initiator.createMessage3()
        initiator.complete()
        val context = deriveContext(session, ownId, isMessage2Answered = false)
        val edhocPath = resource.pathSegments.joinToString("/", prefix = "/") // as OptionSet.path, not percent-encoded
        val security = CombinedRequestSecurity(OscoreClient(context, loggerFactory), message3, loggerFactory, edhocPath) {
            exchange(EdhocOverCoap.continuationRequest(resource, session.peerConnectionIdentifier, it))
        }
        CombinedHandshake(establish(session, context), security)
    }

    /** RFC 9528 §9.8: [context] has its own keys, so those of [session] go unless the application asked for them. */
    private fun establish(session: EdhocSession, context: SecurityContext): EdhocOscoreSession {
        if (!keepsSessionKeys) session.destroy()
        return EdhocOscoreSession(session, context)
    }

    /**
     * Runs [block] with a new Initiator. When it fails or is cancelled at any step, the Initiator is aborted,
     * which wipes X or PRK_4e3m, whichever it holds, its session is destroyed (RFC 9528 §9.8), its C_I is free again,
     * and the server is told if the failure answers a message of its ([reportFailure]).
     *
     * A cancellation while the caller is still active came out of something of the application, such as a credential
     * resolver whose own `withTimeout` expired. It becomes an [EdhocClientFailure], since a `CancellationException`
     * would end a coroutine launched for the handshake without a word.
     */
    private suspend inline fun <T> wipingOnFailure(
        block: (EdhocInitiator, ownId: ClientContexts.Reservation?) -> T,
    ): T {
        val ownId = contexts?.Reservation(config.connectionIdentifiers)
        val ownConfig = if (ownId == null) config else config.withConnectionIdentifiers(ownId)
        val initiator = EdhocInitiator(ownConfig, crypto, loggerFactory).also(onInitiator)
        return try {
            block(initiator, ownId)
        } catch (e: Throwable) {
            val session: EdhocSession? = initiator.session
            initiator.abort(HANDSHAKE_FAILED)
            session?.destroy()
            withContext(NonCancellable) { ownId?.release() }
            val responderId = initiator.peerConnectionIdentifier
            val failure = if (e is CancellationException && currentCoroutineContext().isActive) {
                val diagnostic = EdhocClientFailure.CANCELLED
                EdhocClientFailure("$diagnostic: ${e.message}", e, isReply = responderId != null, diagnostic)
            } else {
                e
            }
            val errorMessage = (failure as? EdhocException)?.errorMessage
            if (responderId != null && errorMessage != null) reportFailure(responderId, errorMessage)
            throw failure
        }
    }

    /**
     * Sends the server [errorMessage] for its session [responderId] (RFC 9528 §6, Appendix A.2.1). It changes nothing
     * for this side, so what becomes of it is only logged; the caller's cancellation passes.
     */
    private suspend fun reportFailure(responderId: ConnectionIdentifier, errorMessage: ByteArray) {
        try {
            val response = withTimeoutOrNull(ERROR_REPORT_TIME) {
                exchange(EdhocOverCoap.continuationRequest(resource, responderId, errorMessage))
            }
            log.debug { "Told the server that session $responderId failed: ${response?.code ?: "no answer"}" }
        } catch (thrown: Throwable) {
            if (thrown is CancellationException && !currentCoroutineContext().isActive) throw thrown
            val e = thrown.asException()
            log.debug { "The server was not told that session $responderId failed: ${e.message}" }
        }
    }

    /**
     * The session's OSCORE context, which is in [contexts] once this returns and keeps [ownId] there. A failure that is
     * not EDHOC's, of [sequenceStore], of [crypto] or of the repository, becomes an
     * [EdhocClientFailure] with it as cause, as the server's becomes an [EdhocServerFailure]; so does a
     * cancellation of their own, such as a store's `withTimeout` expiring, while the caller is still active. The
     * caller's cancellation passes unchanged. [isMessage2Answered]: message_3 is out, so the server waits no longer.
     */
    private suspend fun deriveContext(
        session: EdhocSession,
        ownId: ClientContexts.Reservation?,
        isMessage2Answered: Boolean,
    ): SecurityContext =
        try {
            val context = session.oscoreContext(crypto, sequenceStore ?: EphemeralSequenceNumberStore())
            if (ownId?.keep(context) == false) {
                log.warn { "Context $context not added: its Recipient ID is in use, or the repository is full" }
                val diagnostic = EdhocClientFailure.IDENTIFIER_IN_USE
                throw EdhocClientFailure(diagnostic, cause = null, isReply = !isMessage2Answered, diagnostic)
            }
            context
        } catch (e: EdhocException) {
            throw e
        } catch (thrown: Throwable) {
            if (thrown is CancellationException && !currentCoroutineContext().isActive) throw thrown
            val e = thrown.asException()
            log.warn(e) { "The OSCORE context of session ${session.ownConnectionIdentifier} was not derived" }
            throw EdhocClientFailure("${EdhocClientFailure.DIAGNOSTIC}: ${e.message}", e, isReply = !isMessage2Answered)
        }

    private suspend fun exchangeMessages1And2(initiator: EdhocInitiator) {
        repeat(MAX_NEGOTIATION_ROUNDS) {
            val response = sendMessage1(EdhocOverCoap.message1Request(resource, initiator.createMessage1()))
            checkResponse(response, "message_1")
            try {
                initiator.processMessage2(response.payload)
                return
            } catch (e: EdhocPeerErrorException) {
                // §6.3: the Initiator is back at START with the server's preferred suite selected.
                val next = e.retryWith ?: throw e
                log.debug { "Retrying message_1 with suite ${next.value}" }
            }
        }
        throw EdhocTransferException("Cipher suite negotiation did not converge")
    }

    /**
     * Sends message_1, and once more when the answer is a 4.01 with an Echo option (RFC 9175 §2.3): a busy server asks
     * for a verified address first ([EdhocServer]). A [CoapClient] has answered one such 4.01 by itself, but its server
     * may ask for its own sake as well, to answer message_1 with something much larger.
     */
    private suspend fun sendMessage1(request: CoapRequest): CoapResponse {
        val response = exchange(request)
        val echo = response.options.echo?.takeIf { response.code == CoapCode.UNAUTHORIZED } ?: return response
        log.debug { "The server asks for a verified address; repeating message_1 with its Echo" }
        return exchange(request.toBuilder().options { echo(echo) }.build())
    }

    /**
     * A 2.04 or an EDHOC error response; the latter is handed to EDHOC, which raises the error. But not one that the
     * server blames on itself (RFC 9528 Appendix A.2.3): the code of the response, which EDHOC does not see, tells it
     * from a refusal.
     */
    private fun checkResponse(response: CoapResponse, after: String) {
        if (isEdhocError(response)) {
            val error = if (response.code.isServerError) errorIn(response) else null
            if (error?.code == EdhocError.UNSPECIFIED_ERROR) throw EdhocPeerErrorException(error, isTransient = true)
        } else if (response.code != CoapCode.CHANGED) {
            throw EdhocTransferException("Unexpected ${response.code} after $after", response)
        }
    }

    private fun errorIn(response: CoapResponse): EdhocError? = try {
        EdhocError.decode(response.payload)
    } catch (_: EdhocException) {
        null
    }

    public companion object {
        /** One retry per suite the server can name is plenty; more means the peers cannot agree. */
        private const val MAX_NEGOTIATION_ROUNDS = 4

        private const val HANDSHAKE_FAILED = "Handshake failed"

        /** Room for a first transmission that is lost and one retransmission (ACK_TIMEOUT, RFC 7252 §4.8). */
        private val ERROR_REPORT_TIME = 5.seconds

        /**
         * A handshake that [client] carries to the EDHOC resource [path] of [server] (scheme, host and port;
         * the path and query of [server] are not used), with [CoapClient.request]. The requests go through the
         * client's message security: with [PeerSecurity] they go unprotected, as its `unprotectedPaths` hold
         * the EDHOC resource.
         *
         * @param sequenceStore as for the constructor: null gives each context its own ephemeral store, and
         *   a durable store must hold the contexts of this one server only.
         * @param contexts as for the constructor, by default those of the [PeerSecurity] that [client] was made with.
         *   When the application wrapped that one in another `ClientMessageSecurity`, pass [PeerSecurity.contexts].
         * @param keepsSessionKeys as for the constructor.
         */
        public fun over(
            client: CoapClient,
            server: CoapUri,
            config: EdhocInitiatorConfig,
            crypto: CryptoBackend,
            path: String = EdhocOverCoap.WELL_KNOWN_PATH,
            loggerFactory: LoggerFactory = LoggerFactory.Global,
            sequenceStore: SequenceNumberStore? = null,
            contexts: ClientContexts? = (client.config.security as? PeerSecurity)?.contexts,
            keepsSessionKeys: Boolean = false,
        ): EdhocClientHandshake = EdhocClientHandshake(
            config, crypto, server, path, loggerFactory, sequenceStore, contexts, keepsSessionKeys, client::request,
        )
    }
}
