package dev.kcoap.load

import dev.kcoap.coap.stack.EndpointEvent
import dev.kcoap.coap.stack.EndpointEventListener
import dev.kcoap.log.LogConfig
import dev.kcoap.log.LogLevel
import dev.kcoap.log.LogSink
import dev.kcoap.log.LoggerFactory
import dev.kcoap.transport.Endpoint
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.LongAdder

/** Counts by name, and what must not happen at all: [problems], the first of each kind printed as it comes. */
class Tally {
    private val counts = ConcurrentHashMap<String, LongAdder>()
    private val problems = ConcurrentHashMap<String, LongAdder>()

    fun count(name: String) {
        counts.computeIfAbsent(name) { LongAdder() }.increment()
    }

    operator fun get(name: String): Long = counts[name]?.sum() ?: 0

    /** Something that must not happen, by [kind], a bounded set, with [detail] for whoever looks into it. */
    fun problem(kind: String, detail: String, cause: Throwable? = null) {
        val seen = problems.computeIfAbsent(kind) { LongAdder() }
        seen.increment()
        if (seen.sum() <= SHOWN) {
            println("PROBLEM $kind: $detail")
            cause?.printStackTrace(System.out)
        }
    }

    val problemCount: Long get() = problems.values.sumOf { it.sum() }

    fun describe(): String = sorted(counts)

    fun describeProblems(): String = sorted(problems)

    private fun sorted(of: Map<String, LongAdder>): String =
        of.toSortedMap().entries.joinToString("\n") { (name, count) -> "  %-46s %d".format(name, count.sum()) }

    /**
     * Loggers whose warnings are counted and whose errors are problems: nothing a peer or the network does makes a
     * record at ERROR (docs/logging.md), and here nothing else happens.
     */
    fun loggers(who: String): LoggerFactory = LoggerFactory(
        LogConfig.build {
            level = LogLevel.WARN
            sink = LogSink { record ->
                if (record.level == LogLevel.ERROR) {
                    problem("$who logged an error", "[${record.tag}] ${record.message}", record.error)
                } else {
                    count("$who warned")
                }
            }
        },
    )

    /** Counts what an endpoint dropped, refused, repeated or met twice, by reason and by [name], which gets the peer. */
    fun events(name: (Endpoint) -> String): EndpointEventListener = EndpointEventListener { event ->
        val who = name(event.peer)
        when (event) {
            is EndpointEvent.LimitReached -> count("$who limit ${event.limit}")
            is EndpointEvent.ObserverRemoved -> count("$who observer removed ${event.reason}")
            is EndpointEvent.SecurityRejected -> count("$who security ${event.reason}")
            is EndpointEvent.MessageRejected -> count("$who rejected ${event.reason}")
            is EndpointEvent.ResponseRejected -> count("$who rejected a response ${event.reason}: ${event.detail}")
            is EndpointEvent.Retransmitted -> count("$who retransmitted")
            is EndpointEvent.TransmissionTimedOut -> count("$who gave up")
            is EndpointEvent.DuplicateReceived -> count("$who got a duplicate")
            else -> Unit
        }
    }

    fun events(who: String): EndpointEventListener = events { who }

    private companion object {
        const val SHOWN = 3
    }
}
