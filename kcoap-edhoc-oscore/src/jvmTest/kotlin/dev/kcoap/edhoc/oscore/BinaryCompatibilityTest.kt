package dev.kcoap.edhoc.oscore

import dev.kcoap.coap.CoapCode
import dev.kcoap.crypto.CryptoBackend
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import dev.kcoap.edhoc.EdhocResponderConfig
import dev.kcoap.log.LoggerFactory
import dev.kcoap.oscore.InMemoryContextRepository
import dev.kcoap.oscore.MutableSecurityContextRepository
import dev.kcoap.oscore.SequenceNumberStore
import dev.kcoap.transport.Endpoint
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.TimeSource

/** Code compiled against 0.1.0 calls the signatures of 0.1.0, which source code no longer sees. */
class BinaryCompatibilityTest {
    /** What the compiler calls for `EdhocServer(config, crypto, contexts)`: every other parameter by its default. */
    @Test
    fun theServerConstructorOf0_1_0HasTheDefaults() = runTest {
        val int = Int::class.javaPrimitiveType
        val long = Long::class.javaPrimitiveType
        val constructor = EdhocServer::class.java.getDeclaredConstructor(
            EdhocResponderConfig::class.java, CryptoBackend::class.java, MutableSecurityContextRepository::class.java,
            Boolean::class.javaPrimitiveType, int, int, long, long,
            SequenceNumberStore::class.java, TimeSource::class.java,
            EdhocSessionListener::class.java, EdhocServerEventListener::class.java, LoggerFactory::class.java,
            int, Class.forName("kotlin.jvm.internal.DefaultConstructorMarker"),
        )
        val crypto = DefaultCryptoBackend()
        val peers = Peers.create(crypto)
        val defaultsFromTheFourth = 0b1_1111_1111_1000
        val server = constructor.newInstance(
            peers.responderConfig(), crypto, InMemoryContextRepository(), false, 0, 0, 0L, 0L,
            null, null, null, null, null, defaultsFromTheFourth, null,
        )
        val refused = server.handle(ByteArray(32 * 1024 + 1), Endpoint.Udp("192.0.2.1", 5683))
        assertEquals(CoapCode.REQUEST_ENTITY_TOO_LARGE, refused.code)
        assertEquals(CoapCode.BAD_REQUEST, server.handle(ByteArray(32 * 1024), Endpoint.Udp("192.0.2.1", 5683)).code)
    }
}
