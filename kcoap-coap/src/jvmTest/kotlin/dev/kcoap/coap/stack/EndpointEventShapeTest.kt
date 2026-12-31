package dev.kcoap.coap.stack

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** What the KDoc of [EndpointEvent] promises about all of them, read by reflection, so on the JVM only. */
class EndpointEventShapeTest {
    @Test
    fun everyReasonOfAnEventIsAnEnumAndEveryDetailIsText() {
        val events = EndpointEvent::class.java.declaredClasses.filter { EndpointEvent::class.java.isAssignableFrom(it) }
        assertTrue(events.size >= 20, "${events.size} events")
        val getters = events.flatMap { it.methods.toList() }
        val reasons = getters.filter { it.name == "getReason" }
        val details = getters.filter { it.name == "getDetail" }
        assertEquals(emptyList(), reasons.filterNot { it.returnType.isEnum }, "a reason to count by is a bounded set")
        assertEquals(emptyList(), details.filterNot { it.returnType == String::class.java })
        assertTrue(reasons.size >= 6 && details.size >= 7, "${reasons.size} reasons, ${details.size} details")
    }
}
