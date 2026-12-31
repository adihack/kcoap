package dev.kcoap.coap.fuzz

import dev.kcoap.coap.BlockOption
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.ContentFormat
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.stack.CoapException
import kotlin.coroutines.cancellation.CancellationException
import kotlin.random.Random
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withTimeoutOrNull

/**
 * A real [CoapClient] that calls whatever a client can call on [FuzzResources] at [base], and checks how each call ends:
 * with a response or a [CoapException], within a bounded time, and, where nobody changes what it receives
 * ([isStrict]), with the response to this very request.
 */
class FuzzedClient(
    private val world: FuzzWorld,
    val client: CoapClient,
    private val base: String,
    private val resources: FuzzResources,
    /** Tells the calls of this client from those of others. */
    private val name: String,
    private val isStrict: Boolean,
) {
    private val random = Random(world.random.nextLong())
    private var calls = 0

    /** The latest requests that only read, for [again]. */
    private val reads = ArrayDeque<Read>()

    /** Calls that brought a body of the resource asked. */
    var successes = 0
        private set

    /** [count] calls one after another, with pauses. */
    suspend fun run(count: Int) {
        repeat(count) {
            if (random.nextBoolean()) delay(random.nextInt(0, 3_000).milliseconds)
            anyCall()
        }
    }

    private suspend fun anyCall() {
        val kind = resources.kinds.random(random)
        when (random.nextInt(20)) {
            in 0..3 -> guarded("GET ${kind.path}") { exchange(CoapCode.GET, kind) }
            in 4..5 -> guarded("the same request again") { again() }
            in 6..7 -> guarded("FETCH ${kind.path}") { exchange(CoapCode.FETCH, kind, upload = random.nextInt(0, 4)) }
            in 8..10 -> guarded("POST ${kind.path}") { exchange(CoapCode.POST, kind, upload = random.nextInt(0, 4)) }
            in 11..13 -> {
                val method = listOf(CoapCode.POST, CoapCode.PUT, CoapCode.FETCH, CoapCode.PATCH, CoapCode.IPATCH).random(random)
                guarded("a large $method ${kind.path}") { exchange(method, kind, upload = random.nextInt(4, 100)) }
            }
            14 -> guarded("DELETE ${kind.path}") { exchange(CoapCode.DELETE, kind) }
            in 15..17 -> guarded("observing ${kind.path}") { observe(kind) }
            18 -> guarded("discovery") { client.discover(base) }
            else -> guarded("ping") { client.ping(base) }
        }
    }

    /** Runs [call], which may end with a [CoapException]; one time in eight the caller loses patience. */
    private suspend fun guarded(what: String, call: suspend () -> Unit) {
        val patience = if (random.nextInt(8) == 0) random.nextInt(0, 20_000).milliseconds else null
        val ended = withTimeoutOrNull(patience ?: LONGEST_CALL) {
            try {
                call()
            } catch (_: CoapException) {
                // How a call fails when the peer, the network or the lifecycle ends it.
            } catch (e: CancellationException) {
                if (currentCoroutineContext().isActive) {
                    world.violation("$what of $name was cancelled by something else: ${e.stackTraceToString()}")
                }
                throw e
            } catch (e: FuzzViolation) {
                world.violation("$what of $name: ${e.message}")
            } catch (e: Exception) {
                world.violation("$what of $name threw ${e.stackTraceToString()}")
            }
            true
        }
        if (ended == null && patience == null) world.violation("$what of $name did not end in $LONGEST_CALL")
    }

    /** A request that a response cache may answer the next time (RFC 7252 §5.6), and the chunk its answer starts with. */
    private class Read(val asked: Asked, val request: CoapRequest, val first: Long?)

    private fun remember(read: Read) {
        reads.addLast(read)
        if (reads.size > REMEMBERED) reads.removeFirst()
    }

    /** Asks again what was asked before, maybe while that is still under way: a cached answer is one to this request as well. */
    private suspend fun again() {
        val read = reads.randomOrNull(random) ?: return
        val response = client.request(read.request)
        if (isStrict && read.asked.verify(response, read.first) != null) successes++
    }

    /** What [exchange] and [observe] ask, and what the answer to it looks like. */
    private inner class Asked(val method: CoapCode, val kind: FuzzResources.Kind, upload: Int) {
        private val query = listOf("q=$name${calls++}") + if (upload > 0) listOf("n=$upload") else emptyList()
        val uri: CoapUri = CoapUri.parse("$base/${kind.path}?${query.joinToString("&")}")
        val id: Int = Stamp.requestId(method, "/${kind.path}", query)
        val body: ByteArray = if (upload > 0) Stamp.body(id, 0, 0, upload) else ByteArray(0)
        val request: CoapRequest.Builder = CoapRequest.Builder(method, uri).also {
            it.payload = body
            // A FETCH says how its body is to be read, an empty one included (RFC 8132 §2.3.1).
            if (upload > 0 || method == CoapCode.FETCH) it.contentFormat(ContentFormat.OCTET_STREAM)
        }

        /** The stamp of [response], when it is this request's; [first] is the chunk it starts with, null for a whole body. */
        fun verify(response: CoapResponse, first: Long? = null): Stamp? {
            if (response.code != CoapCode.CONTENT && response.code != CoapCode.CHANGED) return null
            val stamp = Stamp.read(response.payload)
            if (stamp.request != id || stamp.body != Stamp.bodyId(body)) {
                throw FuzzViolation("$uri got the body of another request: $stamp")
            }
            val isWhole = stamp.index == 0 && stamp.chunks == kind.chunks
            val isAnotherPart = if (first == null) !isWhole else stamp.index.toLong() != first
            if (isAnotherPart) throw FuzzViolation("$uri got a part of the body as the whole: $stamp")
            return stamp
        }
    }

    private suspend fun exchange(method: CoapCode, kind: FuzzResources.Kind, upload: Int = 0) {
        val asked = Asked(method, kind, upload)
        val request = asked.request
        if (random.nextInt(4) == 0) request.nonConfirmable()
        var first: Long? = null
        request.options {
            when (random.nextInt(12)) {
                0 -> etag(byteArrayOf((kind.revision shr 8).toByte(), kind.revision.toByte()))
                1 -> accept(if (random.nextInt(4) == 0) ContentFormat.CBOR else ContentFormat.OCTET_STREAM)
                2 -> noResponse(random.nextInt(0, 32))
                3 -> size2(0)
                4 -> if (method == CoapCode.GET) {
                    // A single block of the representation (RFC 7959 §2.4).
                    val block = BlockOption(random.nextLong(0, 6), more = false, sizeExponent = random.nextInt(0, 7))
                    block2(block)
                    if (block.number > 0) first = block.offset / Stamp.SIZE
                }
                5 -> hopLimit(random.nextInt(1, 256))
            }
        }
        val built = request.build()
        val isRead = method == CoapCode.GET || method == CoapCode.FETCH
        if (isRead && (built.options.noResponse ?: 0) and 26 != 26) remember(Read(asked, built, first))
        // Every class of responses suppressed (RFC 7967 §2.1): nothing to wait for, and mostly nothing to verify.
        val isSilent = (built.options.noResponse ?: 0) and 26 == 26
        val response = (if (isSilent) client.send(built) else client.request(built)) ?: return
        if (isStrict && asked.verify(response, first) != null) successes++
    }

    private suspend fun observe(kind: FuzzResources.Kind) {
        val method = if (random.nextInt(3) == 0) CoapCode.FETCH else CoapCode.GET
        val asked = Asked(method, kind, upload = if (method == CoapCode.FETCH) random.nextInt(0, 4) else 0)
        if (random.nextInt(4) == 0) asked.request.nonConfirmable()
        val request = asked.request.build()
        // Whoever asks for the same in the meantime may get a notification from the cache (RFC 7641 §3.3).
        remember(Read(asked, request, first = null))
        var last = 0
        // A collector stops after some notifications, or when it has waited long enough.
        withTimeoutOrNull(random.nextInt(1_000, 60_000).milliseconds) {
            client.observe(request).take(random.nextInt(1, 8)).collect { response ->
                if (!isStrict) return@collect
                val stamp = asked.verify(response) ?: return@collect
                successes++
                // RFC 7641 §3.4: never an older state after a newer one. Of a body in blocks nobody can say: its later blocks
                // are asked for without Observe, and may be those of a newer state than its notification.
                if (stamp.revision < last && kind.chunks * Stamp.SIZE <= SMALLEST_BLOCK) {
                    throw FuzzViolation("revision ${stamp.revision} of ${asked.uri} came after $last")
                }
                last = stamp.revision
            }
        }
    }

    /**
     * What a client that has nothing to do with the attack does once it is over: every method, bodies of one message and
     * of many, and with [observes] an observation that hears of a change. All of it has to work.
     */
    suspend fun mustSucceed(observes: Boolean) {
        for (kind in resources.kinds) {
            required("GET ${kind.path}") { asked(CoapCode.GET, kind) }
            required("PUT ${kind.path}") { asked(CoapCode.PUT, kind, upload = kind.chunks) }
        }
        required("POST") { asked(CoapCode.POST, resources.kinds.first(), upload = 1) }
        if (!observes) return
        val kind = resources.kinds.first()
        required("an observation") {
            val asked = Asked(CoapCode.GET, kind, 0)
            val revisions = mutableListOf<Int>()
            client.observe(asked.request.build()).take(2).collect { response ->
                revisions += asked.verify(response)?.revision ?: throw FuzzViolation("a notification with ${response.code}")
                if (revisions.size == 1) kind.change()
            }
            if (revisions.size != 2 || revisions[1] <= revisions[0]) throw FuzzViolation("notifications of revisions $revisions")
        }
    }

    private suspend fun asked(method: CoapCode, kind: FuzzResources.Kind, upload: Int = 0) {
        val start = world.now
        while (world.now - start < MOST_PATIENCE) {
            val asked = Asked(method, kind, upload)
            val response = client.request(asked.request.build())
            if (asked.verify(response) != null) return
            // Uploads the attack left unfinished may still take all the room there is: RFC 7252 §5.9.3.4 says when to try again.
            if (response.code != CoapCode.SERVICE_UNAVAILABLE) {
                throw FuzzViolation("answered ${response.code} \"${response.payload.decodeToString()}\"")
            }
            delay(response.options.maxAge.seconds)
        }
        throw FuzzViolation("refused for $MOST_PATIENCE")
    }

    private suspend fun required(what: String, call: suspend () -> Unit) {
        try {
            withTimeoutOrNull(LONGEST_CALL) { call(); true } ?: throw FuzzViolation("no answer in $LONGEST_CALL")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Throwable) {
            world.violation("after the attack, $what of $name failed: $e")
        }
    }

    private companion object {
        /** Every exchange of a call ends within the client's request timeout, and no call here needs hundreds that fail. */
        val LONGEST_CALL = 2.hours

        /** The state of the attack lives NON_PARTIAL_TIMEOUT, 247 s, at most (RFC 9177 §7.2). */
        val MOST_PATIENCE = 5.minutes

        const val REMEMBERED = 6

        /** The smallest block a client or server of a round uses ([FuzzWorld.clientConfig]). */
        const val SMALLEST_BLOCK = 32
    }
}
