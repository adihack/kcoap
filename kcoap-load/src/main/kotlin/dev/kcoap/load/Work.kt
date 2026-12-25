package dev.kcoap.load

import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapRequest
import dev.kcoap.coap.CoapResponse
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.common.KcoapException
import java.util.concurrent.atomic.AtomicLong
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull

/**
 * What a client does with the server, one operation at a time, each checked: the answer is the one asked for, whole, a
 * POST took effect at most once, no notification is older than the one before it, and every call ends within [limit].
 */
class Work(private val server: LoadServer, private val tally: Tally, private val limit: Duration) {
    /**
     * Runs one operation of [device], chosen by chance. A [KcoapException] is an outcome like any other where the network
     * loses datagrams ([mayFail]) and a problem where it does not. Returns false when the client had better reconnect.
     */
    suspend fun next(device: Device, mayFail: Boolean): Boolean {
        val operation = OPERATIONS[Random.nextInt(OPERATIONS.size)]
        try {
            withTimeout(limit) { run(operation, device) }
            tally.count("done ${operation.name.lowercase()}")
            return true
        } catch (e: TimeoutCancellationException) {
            tally.problem("a call did not end", "$operation over ${device.kind} after $limit", e)
        } catch (e: KcoapException) {
            val reason = (e as? CoapException)?.reason ?: e::class.simpleName
            tally.count("failed $reason")
            if (!mayFail) {
                val detail = "$operation over ${device.kind}: $reason ${e.message}"
                tally.problem("failed without loss", detail, e)
            }
        } catch (e: IllegalStateException) {
            tally.problem("wrong answer", "$operation over ${device.kind}: ${e.message}")
        }
        return false
    }

    private enum class Operation {
        GET,
        NON_GET,
        SLOW_GET,
        GET_BLOCKS,
        GET_BODY,
        PUT,
        PUT_BODY,
        POST,
        CANCELLED_GET,
        CANCELLED_BODY,
        OBSERVE,
        OBSERVE_BLOCKS,
        NOT_FOUND,
        PING,
        RENEW,
    }

    private suspend fun run(operation: Operation, device: Device) {
        when (operation) {
            Operation.GET -> get(device, SMALL)
            Operation.NON_GET -> get(device, SMALL, confirmable = false)
            Operation.SLOW_GET -> get(device, SMALL, wait = 1_300)
            Operation.GET_BLOCKS -> get(device, 3_000)
            Operation.GET_BODY -> get(device, BODY)
            Operation.PUT -> put(device, SMALL)
            Operation.PUT_BODY -> put(device, BODY)
            Operation.POST -> post(device)
            Operation.CANCELLED_GET -> withTimeoutOrNull(Random.nextInt(4).milliseconds) { get(device, SMALL) }
            Operation.CANCELLED_BODY -> withTimeoutOrNull(Random.nextInt(60).milliseconds) {
                if (Random.nextBoolean()) get(device, BODY) else put(device, BODY)
            }
            Operation.OBSERVE -> observe(device, server.tickers[Random.nextInt(2)], Random.nextInt(1, 8))
            Operation.OBSERVE_BLOCKS -> observe(device, server.tickers[2], 2)
            Operation.NOT_FOUND -> expect(device.client.get(device.uri("nothing", "here")), CoapCode.NOT_FOUND)
            Operation.PING -> device.client.ping(device.server)
            // A new OSCORE context, while other calls may still use the old one. Only a client with EDHOC can.
            Operation.RENEW -> if (!device.renew(Random.nextBoolean())) get(device, SMALL)
        }
    }

    private suspend fun get(device: Device, size: Int, confirmable: Boolean = true, wait: Int? = null) {
        val seed = seeds.incrementAndGet()
        val query = listOfNotNull("s=$seed", "n=$size", wait?.let { "ms=$it" })
        val response = try {
            device.client.request(
                CoapRequest.Builder(CoapCode.GET, device.uri("data", query = query))
                    .apply { isConfirmable = confirmable }.build(),
            )
        } catch (e: CoapException) {
            // Nobody sends a Non-confirmable request again (RFC 7252 §4.3).
            if (!confirmable && e.reason == CoapException.Reason.RESPONSE_TIMEOUT) {
                return tally.count("lost a NON request")
            }
            throw e
        }
        expect(response, CoapCode.CONTENT)
        Bodies.problem(response.payload, seed, size)?.let { error("a body of seed $seed $it") }
    }

    private suspend fun put(device: Device, size: Int) {
        val seed = seeds.incrementAndGet()
        val uri = device.uri("data", query = listOf("s=$seed", "n=$size"))
        val isRenewed = device.watchRenewals()
        val response = device.client.put(uri, Bodies.of(seed, size))
        // The server keeps an upload for the context it began with, so the blocks of a new one find nothing to continue.
        if (response.code == CoapCode.REQUEST_ENTITY_INCOMPLETE && isRenewed()) {
            return tally.count("an upload met a new context")
        }
        expect(response, CoapCode.CHANGED)
    }

    private suspend fun post(device: Device) {
        val id = seeds.incrementAndGet()
        server.posts.expect(id)
        var answered = false
        try {
            expect(device.client.post(device.uri("post", query = listOf("id=$id")), ByteArray(0)), CoapCode.CHANGED)
            answered = true
        } finally {
            val runs = server.posts.runsOf(id)
            check(runs <= 1 && (!answered || runs == 1)) { "a POST ran $runs times, answered: $answered" }
        }
    }

    private suspend fun observe(device: Device, ticker: Ticker, notifications: Int) {
        var last = -1L
        val whole = withTimeoutOrNull(30.seconds) {
            device.client.observe(device.uri("tick", "${ticker.index}")).take(notifications).collect { response ->
                expect(response, CoapCode.CONTENT)
                val count = Ticker.countIn(response.payload, ticker.index)
                check(count >= last) { "a notification of state $count after one of $last" }
                check(count <= ticker.state.get()) { "a notification of state $count, which has not been yet" }
                last = count
                tally.count("notifications")
            }
            true
        }
        // Late, not lost: a Confirmable notification waits for its retransmission, and the next state may supersede it.
        if (whole == null) tally.count("left an observation early")
    }

    private fun expect(response: CoapResponse, code: CoapCode) {
        check(response.code == code) { "${response.code} instead of $code: ${response.payloadAsText()}" }
    }

    private companion object {
        const val SMALL = 32
        const val BODY = 100_000
        val seeds = AtomicLong(System.nanoTime())

        /** Each operation as often as its share. */
        val OPERATIONS: List<Operation> = mapOf(
            Operation.GET to 35, Operation.NON_GET to 6, Operation.SLOW_GET to 3, Operation.GET_BLOCKS to 8,
            Operation.GET_BODY to 3, Operation.PUT to 10, Operation.PUT_BODY to 3, Operation.POST to 10,
            Operation.CANCELLED_GET to 5, Operation.CANCELLED_BODY to 2,
            Operation.OBSERVE to 8, Operation.OBSERVE_BLOCKS to 2, Operation.NOT_FOUND to 3, Operation.PING to 2,
            Operation.RENEW to 3,
        ).flatMap { (operation, share) -> List(share) { operation } }
    }
}
