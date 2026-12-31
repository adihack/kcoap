package dev.kcoap.coap.fuzz

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessageType
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.RequestFreshness
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.transport.Endpoint
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.delay

/**
 * The resources a fuzzed server offers, whose every body is [Stamp]ed, and what their handlers check: that an upload of
 * a client whose messages nobody changes arrives whole, and that no request that must not have its effect twice runs
 * twice.
 */
class FuzzResources(private val world: FuzzWorld) {
    /** The peers whose requests reach the server as they were sent: only what they upload is checked. */
    val honest = mutableSetOf<Endpoint>()

    /** Whether a request reaches its handler as a client sent it, so that what it uploads and how often it runs can be checked. */
    var isTrusted: (RequestContext) -> Boolean = { it.peer in honest }

    /**
     * Whether some resources ask for fresh requests (RFC 9175 §2.3), which only a protected one can be. A request that one
     * asks to repeat has not run yet, so it still runs once, and an upload it asks about in the middle still arrives whole.
     */
    var mayAskForFreshRequests: Boolean = false

    class Kind(val path: String, val chunks: Int, val notifications: CoapMessageType?, val delay: Duration = Duration.ZERO) {
        val size: Int get() = chunks * Stamp.SIZE
        var revision = 1
        lateinit var resource: ObservableResource

        /** A new revision, which every observer hears of (RFC 7641 §4.2). */
        fun change() {
            revision++
            resource.notifyObservers()
        }
    }

    val kinds: List<Kind> = listOf(
        Kind("small", 1, CoapMessageType.CON),
        Kind("some", 9, CoapMessageType.NON),
        Kind("large", 130, CoapMessageType.CON),
        // Longer than separateResponseDelay, so these answer separately (RFC 7252 §5.2.2).
        Kind("slow", 5, null, 2_500.milliseconds),
        Kind("slower", 40, CoapMessageType.NON, 20.seconds),
    )

    fun kind(path: String): Kind? = kinds.find { "/${it.path}" == path }

    private class Run(val peer: Endpoint, val messageId: Int, val at: Duration)

    private val runs = mutableListOf<Run>()
    private val effects = HashMap<String, Int>()

    fun routes(builder: ResourceBuilder) {
        for (kind in kinds) {
            kind.resource = builder.resource(kind.path) {
                kind.notifications?.let { observable(it) }
                if (mayAskForFreshRequests && world.random.nextInt(3) == 0) {
                    freshness = RequestFreshness(FRESHNESS, if (world.random.nextBoolean()) EVERY_METHOD else null)
                }
                get { represent(kind, this) }
                fetch { represent(kind, this) }
                for (method in listOf(CoapCode.POST, CoapCode.PUT, CoapCode.DELETE, CoapCode.PATCH, CoapCode.IPATCH)) {
                    on(method) { take(kind, this) }
                }
            }
        }
    }

    private suspend fun represent(kind: Kind, context: RequestContext): CoapResponse {
        if (kind.delay > Duration.ZERO && !context.isNotification) delay(kind.delay)
        checkUpload(context)
        val etag = byteArrayOf((kind.revision shr 8).toByte(), kind.revision.toByte())
        if (context.options.etags.any { it.contentEquals(etag) }) return CoapResponse(CoapCode.VALID).withOptions { etag(etag) }
        return CoapResponse.content(body(kind, context), ContentFormat.OCTET_STREAM).withOptions { etag(etag) }
    }

    private suspend fun take(kind: Kind, context: RequestContext): CoapResponse {
        if (context.method == CoapCode.POST || context.method == CoapCode.PATCH) countRun(context)
        if (kind.delay > Duration.ZERO) delay(kind.delay)
        checkUpload(context)
        kind.change()
        if (context.method == CoapCode.DELETE) return CoapResponse.deleted()
        return CoapResponse(CoapCode.CHANGED, payload = body(kind, context))
    }

    private fun body(kind: Kind, context: RequestContext): ByteArray {
        val request = Stamp.requestId(context.method, context.path, context.query)
        return Stamp.body(request, Stamp.bodyId(context.payload), kind.revision, kind.chunks)
    }

    /**
     * POST and PATCH run at most once for a Message ID of a peer (RFC 7252 §4.5), and at most once for each call of a
     * client that no one speaks for: calls have a query of their own, `q=<number>`.
     */
    private fun countRun(context: RequestContext) {
        val run = Run(context.peer, context.message.messageId, world.now)
        // Connections have no Message IDs (RFC 8323 §2.2): there a message arrives once, or the peer sent it twice.
        val hasMessageIds = context.peer is Endpoint.Udp || context.peer is Endpoint.Secure
        if (hasMessageIds) {
            if (runs.any { it.peer == run.peer && it.messageId == run.messageId && run.at - it.at < NON_LIFETIME }) {
                world.violation("${context.method} ${context.path} of ${run.peer} ran twice for Message ID ${run.messageId}")
            }
            runs += run
        }
        if (!isTrusted(context)) return
        val call = "${context.method} ${context.path}?${context.query}"
        val count = (effects[call] ?: 0) + 1
        effects[call] = count
        // A response held back for an address check and then evicted for room runs again, as CoapServerConfig.amplification says.
        val isEvicted = world.events
            .any { it is EndpointEvent.LimitReached && it.limit == EndpointEvent.LimitReached.Limit.HELD_BACK_RESPONSES }
        if (count > 1 && !isEvicted) world.violation("$call had its effect $count times")
    }

    /** A request says in its query, `n=<chunks>`, how long its body is. */
    private fun checkUpload(context: RequestContext) {
        if (!isTrusted(context) || context.isNotification) return
        val chunks = context.query.find { it.startsWith("n=") }?.drop(2)?.toIntOrNull() ?: 0
        val what = "the body of ${context.method} ${context.path}?${context.query}"
        if (context.payloadSize != chunks * Stamp.SIZE) world.violation("$what has ${context.payloadSize} bytes")
        if (chunks == 0 || context.payloadSize == 0) return
        world.checking({ what }) {
            val stamp = Stamp.read(context.payload)
            val expected = Stamp.requestId(context.method, context.path, context.query)
            if (stamp.request != expected || stamp.index != 0) throw FuzzViolation("$stamp belongs to another request")
        }
    }

    private companion object {
        /** RFC 7252 §4.8.2: the shorter of the two times a Message ID is remembered. */
        val NON_LIFETIME = 145.seconds

        /** Shorter than what a request may take on a bad network, so that some come too late. */
        val FRESHNESS = 10.seconds

        /** Reading as well, which need not be fresh by default. */
        val EVERY_METHOD = setOf(
            CoapCode.GET, CoapCode.FETCH, CoapCode.POST, CoapCode.PUT, CoapCode.DELETE, CoapCode.PATCH, CoapCode.IPATCH,
        )
    }
}
