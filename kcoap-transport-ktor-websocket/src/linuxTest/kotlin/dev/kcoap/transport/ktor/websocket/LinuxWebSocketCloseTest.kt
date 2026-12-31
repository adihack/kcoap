package dev.kcoap.transport.ktor.websocket

import dev.kcoap.transport.MessageConnection
import dev.kcoap.transport.ktor.websocket.server.KtorWebSocketListener
import io.ktor.server.cio.CIO
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

/**
 * ktor's CIO client on Linux native, closed right after a message. ktor's `webSocketSession` lost such messages on the JVM
 * only (`HostileWebSocketServerTest`); this one watches over the native target.
 */
class LinuxWebSocketCloseTest {
    /** RFC 8323 §5.5, RFC 6455 §7.1.2: a Release sent before a close arrives, and the close is an orderly one. */
    @Test
    fun rfc8323Section5_5WhatIsSentBeforeACloseArrives() = runBlocking {
        withContext(Dispatchers.Default) {
            withTimeout(60.seconds) {
                val listener = KtorWebSocketListener.start(CIO, "127.0.0.1", 0)
                val connector = KtorWebSocketConnector()
                try {
                    repeat(300) { round ->
                        coroutineScope {
                            val accepted = async { listener.accept() }
                            val client = assertIs<MessageConnection>(connector.connect(listener.localEndpoint!!))
                            val server = assertIs<MessageConnection>(accepted.await())
                            client.send(ByteArray(20) { 1 })
                            client.close()
                            assertContentEquals(ByteArray(20) { 1 }, server.receive(), "round $round")
                            assertNull(server.receive(), "round $round")
                            server.close()
                        }
                    }
                } finally {
                    connector.close()
                    listener.close()
                }
            }
        }
    }
}
