package dev.kcoap.transport.ktor

import dev.kcoap.coap.stack.CoapException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.IOException

class HostLookupTest {
    private val first = IpAddress(byteArrayOf(192.toByte(), 0, 2, 1))
    private val second = IpAddress(byteArrayOf(192.toByte(), 0, 2, 2))

    private fun assertUnresolved(host: String, why: String, failure: CoapException) {
        assertEquals(CoapException.Reason.UNRESOLVED_HOST, failure.reason)
        assertEquals("Cannot resolve '$host': $why", failure.message)
    }

    /** The timers of a CoAP endpoint run on its dispatcher, which a lookup that takes 30 seconds must leave free. */
    @Test
    fun aBlockingLookupLeavesTheCallersThreadFree() = runTest {
        val gate = CompletableDeferred<Unit>()
        val lookup = HostLookup {
            // Blocks its thread, as the platform's call does; on the caller's it would wait here for itself.
            runBlocking { withTimeout(10.seconds) { gate.await() } }
            listOf(first)
        }
        launch { gate.complete(Unit) }
        assertEquals(listOf(first), lookup.addressesOf("device.example"))
    }

    @Test
    fun aCallerOutOfTimeLeavesWhileTheLookupStillBlocks() = real {
        val gate = CompletableDeferred<Unit>()
        val lookup = HostLookup {
            runBlocking { withTimeoutOrNull(10.seconds) { gate.await() } }
            listOf(first)
        }
        val start = TimeSource.Monotonic.markNow()
        assertNull(withTimeoutOrNull(0.1.seconds) { lookup.addressesOf("device.example") })
        assertTrue(start.elapsedNow() < 5.seconds)
        gate.complete(Unit)
    }

    @Test
    fun aLiteralIsNotLookedUp() = runTest {
        val lookup = HostLookup { error("looked up $it") }
        assertEquals("192.0.2.1", lookup.addressesOf("192.0.2.1").single().text)
        assertEquals("2001:db8::1", lookup.addressesOf("2001:DB8:0::1").single().text)
    }

    /** Interfaces come and go, so this may pass, as a lookup without network does. */
    @Test
    fun aZoneWithoutInterfaceIsUnresolved() = runTest {
        val failure = assertFailsWith<CoapException> { HostLookup().addressesOf("fe80::1%nosuch0") }
        assertUnresolved("fe80::1%nosuch0", "This host has no network interface 'nosuch0'", failure)
    }

    /** The failure a caller can tell from one worth a retry: the URI names a host that does not exist. */
    @Test
    fun aHostWithoutAddressIsUnresolvedAndNamedInTheFailure() = runTest {
        val cause = IOException("Name or service not known")
        val failure = assertFailsWith<CoapException> { HostLookup { throw cause }.addressesOf("nosuch.example") }
        assertUnresolved("nosuch.example", "Name or service not known", failure)
        assertEquals("Name or service not known", failure.cause?.message)
        assertUnresolved("bare.example", "it has no address", assertFailsWith { HostLookup { emptyList() }.addressesOf("bare.example") })
    }

    /** RFC 3986 §7.4: inet_aton, behind the platforms' resolvers, reads `010.0.0.1` as 8.0.0.1 and `1` as 0.0.0.1. */
    @Test
    fun textThatOnlyAResolverTakesForAnAddressIsRefused() = runTest {
        val lookup = HostLookup { error("looked up $it") }
        for (host in listOf("010.0.0.1", "127.1", "2130706433", "0x7f.0.0.0X1", "0xC0a80001", "0x", "10.0.0.1.", "", ".", "a b", "a\u0000.example", "::g", "h:1")) {
            assertUnresolved(host, "it is neither a host name nor an IP address", assertFailsWith { lookup.addressesOf(host) })
        }
        assertEquals(listOf(first), HostLookup { listOf(first) }.addressesOf("0x7f.example"), "a name may have a number in it")
        assertEquals(listOf(first), HostLookup { listOf(first) }.addressesOf("0xsensor"), "or begin like one")
        assertEquals(listOf(first), HostLookup { listOf(first) }.addressesOf("device.example."), "and end in the root's dot")
    }

    @Test
    fun thePlatformKnowsLocalhostAndRefusesAnImpossibleName() = real {
        val addresses = HostLookup().addressesOf("localhost").map { it.text }
        assertTrue("127.0.0.1" in addresses || "::1" in addresses, "$addresses")
        assertEquals("127.0.0.1", HostLookup().bindAddressOf("localhost").text)
        // RFC 1035 §2.3.4: a label has 63 octets at most, so the platform fails without asking a DNS server, which
        // may be slow or missing where the tests run.
        val name = "a".repeat(64) + ".example"
        val failure = assertFailsWith<CoapException> { HostLookup().addressesOf(name) }
        assertEquals(CoapException.Reason.UNRESOLVED_HOST, failure.reason)
        assertTrue(failure.message.orEmpty().startsWith("Cannot resolve '$name': "), failure.message)
    }

    @Test
    fun aSocketIsBoundToTheIpv4AddressOfAName() = runTest {
        val ipv6 = IpAddress(ByteArray(16) { 1 })
        assertEquals(first, HostLookup { listOf(ipv6, first, second) }.bindAddressOf("gateway.example"))
        assertEquals(ipv6, HostLookup { listOf(ipv6) }.bindAddressOf("gateway.example"))
    }

    @Test
    fun theNextAddressIsTriedWhenOneRefuses() = runTest {
        val tried = mutableListOf<IpAddress>()
        val opened = HostLookup { listOf(first, second) }.connect("device.example") { address ->
            tried += address
            if (address == first) throw IOException("refused")
            "open"
        }
        assertEquals("open", opened)
        assertEquals(listOf(first, second), tried)
    }

    @Test
    fun anAddressThatDoesNotAnswerGivesWayToTheNextAfterFiveSeconds() = runTest {
        val opened = HostLookup { listOf(first, second) }.connect("device.example") { address ->
            if (address == first) awaitCancellation()
            address
        }
        assertEquals(second, opened)
        assertEquals(5000, currentTime)
    }

    @Test
    fun theOnlyAddressHasAsLongAsTheCallerWaits() = runTest {
        val opened = HostLookup { listOf(first) }.connect("device.example") {
            delay(29.seconds)
            it
        }
        assertEquals(first, opened)
    }

    /** A connection that nobody gets is one that nobody closes. */
    @Test
    fun aConnectionThatOpensAsTheCallerIsCancelledIsNotLost() = runTest {
        var opened: IpAddress? = null
        lateinit var caller: Job
        caller = launch {
            opened = HostLookup { listOf(first, second) }.connect("device.example") { address ->
                withContext(NonCancellable) {
                    delay(1.seconds)
                    caller.cancel()
                }
                address
            }
        }
        caller.join()
        assertEquals(first, opened)
    }

    @Test
    fun whenNoAddressAcceptsTheFirstFailureIsReportedWithTheOthers() = runTest {
        val failure = assertFailsWith<IOException> {
            HostLookup { listOf(first, second) }.connect<Unit>("device.example") { throw IOException("$it refused") }
        }
        assertEquals("192.0.2.1 refused", failure.message)
        assertEquals(listOf<String?>("192.0.2.2 refused"), failure.suppressedExceptions.map { it.message })
    }

    @Test
    fun aCancelledCallerTriesNoFurtherAddress() = runTest {
        val tried = mutableListOf<IpAddress>()
        val isTrying = CompletableDeferred<Unit>()
        val attempt = launch {
            HostLookup { listOf(first, second) }.connect<Unit>("device.example") { address ->
                tried += address
                isTrying.complete(Unit)
                awaitCancellation()
            }
        }
        isTrying.await()
        attempt.cancel()
        attempt.join()
        assertEquals(listOf(first), tried)
    }
}
