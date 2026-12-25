package dev.kcoap.coap

import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.CoapClientConfig
import dev.kcoap.coap.client.EndpointResolver
import dev.kcoap.coap.client.ResponseCacheConfig
import dev.kcoap.coap.server.CoapServer
import dev.kcoap.coap.server.ResourceBuilder
import dev.kcoap.coap.stack.CoapException
import dev.kcoap.testkit.LinkConditions
import dev.kcoap.transport.Endpoint
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest

/**
 * RFC 7252 §5.9.1.1, §5.9.1.2, §5.9.1.4 and §5.10.7: a request that may change a resource makes what the client keeps of it doubtful. Each
 * test first shows that the GET it is about needs no message without the change.
 */
class ResponseCacheInvalidationTest {
    private class Setup(val fixture: StackFixture, val server: CoapServer, val client: CoapClient) {
        fun uri(path: String = "/r") = fixture.uri(server, path)

        suspend fun get(path: String = "/r"): String = client.get(uri(path)).payloadAsText()

        /** Whether a GET of [path] asks the server. */
        suspend fun asks(path: String = "/r"): Boolean {
            val before = fixture.sentBy(client.endpoint).count { it.isRequest }
            client.get(uri(path))
            return fixture.sentBy(client.endpoint).count { it.isRequest } > before
        }

        /** Fills the cache with [paths] and checks that they are in it. */
        suspend fun fill(vararg paths: String) = paths.forEach {
            client.get(uri(it))
            assertEquals(false, asks(it), "$it is kept")
        }
    }

    private suspend fun TestScope.setup(
        configure: CoapClientConfig.Builder.() -> Unit = {},
        routes: ResourceBuilder.() -> Unit,
    ): Setup {
        val fixture = StackFixture(this)
        val server = fixture.server(routes = routes)
        val config = CoapClientConfig {
            responseCache = ResponseCacheConfig()
            configure()
        }
        return Setup(fixture, server, fixture.client(config))
    }

    /** A resource whose GET gives [state]. */
    private fun ResourceBuilder.stateful(name: String, more: ResourceBuilder.() -> Unit = {}) = resource(name) {
        get { CoapResponse.content("$name ${state[name]}") }
        more()
    }

    private val state = mutableMapOf<String, String>()

    @Test
    fun everyMethodThatMayChangeAResourceInvalidatesIt() = runTest {
        val setup = setup {
            stateful("r") {
                for (method in WRITES) {
                    on(method) {
                        state["r"] = "$method"
                        CoapResponse.changed()
                    }
                }
            }
            stateful("other")
        }
        for (method in WRITES) {
            setup.fill("/r", "/r?q=1", "/other")

            setup.client.request(method, CoapUri.parse(setup.uri()))

            assertEquals("r $method", setup.get(), "$method")
            assertEquals(true, setup.asks("/r?q=1"), "another query of the same resource, after $method")
            assertEquals(false, setup.asks("/other"), "another path has nothing to do with it")
        }
    }

    @Test
    fun rfc7252Section5_10_7TheLocationIsInvalidatedToo() = runTest {
        val setup = setup {
            get { CoapResponse.content("root") }
            stateful("list") {
                post { CoapResponse.created("list", "7") }
                put { CoapResponse(CoapCode.CREATED, OptionSet.build { locationQuery("id=7") }) }
                resource("7") { get { CoapResponse.content("item") } }
            }
        }
        setup.fill("/list/7", "/")
        setup.client.post(setup.uri("/list"))
        assertEquals(true, setup.asks("/list/7"))
        assertEquals(false, setup.asks("/"))

        setup.client.put(setup.uri("/list"))
        assertEquals(true, setup.asks("/"), "Location-Query without Location-Path is about the root")
        assertEquals(false, setup.asks("/list/7"))
    }

    @Test
    fun aNameAtANewAddressIsTheSameResource() = runTest {
        var address: Endpoint? = null
        val byName = EndpointResolver { uri -> address?.takeIf { uri.host == "example.org" } ?: EndpointResolver.Default.resolve(uri) }
        val setup = setup(configure = { resolver = byName }) {
            stateful("r") { put { CoapResponse.changed() } }
        }
        val second = setup.fixture.server { stateful("r") }
        address = setup.fixture.address(setup.server.endpoint)
        val name = "coap://example.org/r"
        suspend fun asks(): Boolean {
            val before = setup.fixture.traffic.size
            setup.client.get(name)
            return setup.fixture.traffic.size > before
        }
        assertEquals(listOf(true, false), List(2) { asks() })

        // The PUT goes to another address of the same name.
        address = setup.fixture.address(second.endpoint)
        setup.client.put(name)

        address = setup.fixture.address(setup.server.endpoint)
        assertEquals(true, asks())
        assertEquals(false, asks())
        setup.client.put(setup.fixture.uri(second, "/r"))
        assertEquals(false, asks(), "a request to another server by its address is about another resource")
    }

    @Test
    fun aWriteWithoutAnAnswerInvalidatesToo() = runTest {
        val setup = setup(configure = { requestTimeout = 5.seconds }) {
            stateful("r") {
                put {
                    state["r"] = "written"
                    delay(1.seconds * 1000)
                    CoapResponse.changed()
                }
            }
        }
        state["r"] = "old"
        setup.fill("/r")

        assertFailsWith<CoapException> { setup.client.put(setup.uri()) }

        assertEquals("r written", setup.get(), "a request that timed out may have been processed")
    }

    @Test
    fun aCancelledWriteInvalidatesToo() = runTest {
        val written = CompletableDeferred<Unit>()
        val setup = setup {
            stateful("r") {
                put {
                    state["r"] = "written"
                    written.complete(Unit)
                    delay(10.seconds)
                    CoapResponse.changed()
                }
            }
        }
        state["r"] = "old"
        setup.fill("/r")

        val put = launch { setup.client.put(setup.uri()) }
        written.await()
        put.cancelAndJoin()

        assertEquals("r written", setup.get())
    }

    @Test
    fun anErrorAnswerInvalidatesToo() = runTest {
        val setup = setup { stateful("r") { put { CoapResponse(CoapCode.INTERNAL_SERVER_ERROR) } } }
        setup.fill("/r")

        setup.client.put(setup.uri())

        assertEquals(true, setup.asks(), "a 5.00 may come from half of the work")
    }

    @Test
    fun aGetDuringAPutAsksTheServer() = runTest {
        val proceed = CompletableDeferred<Unit>()
        val started = CompletableDeferred<Unit>()
        val setup = setup {
            stateful("r") {
                put {
                    started.complete(Unit)
                    proceed.await()
                    state["r"] = "new"
                    CoapResponse.changed()
                }
            }
        }
        state["r"] = "old"
        setup.fill("/r")

        // The server acknowledges after a second, and the GET can go out.
        val put = async { setup.client.put(setup.uri()) }
        started.await()
        delay(2.seconds)
        assertEquals(true, setup.asks(), "the PUT may have acted by now")
        assertEquals("r old", setup.get(), "which it has not")
        proceed.complete(Unit)
        put.await()

        assertEquals("r new", setup.get(), "the answer from in between is not kept for later")
    }

    @Test
    fun aGetOvertakenByAPutIsNotKept() = runTest {
        val setup = setup(
            routes = {
                resource("r") {
                    get {
                        val read = state["r"]
                        delay(3.seconds)
                        CoapResponse.content("$read")
                    }
                    put {
                        state["r"] = "new"
                        CoapResponse.changed()
                    }
                }
            },
        )
        setup.fixture.network.conditions = LinkConditions(latency = 10.milliseconds)
        state["r"] = "old"
        val slow = async { setup.get() }
        delay(2.seconds)

        setup.client.put(setup.uri())

        assertEquals("old", slow.await())
        assertEquals("new", setup.get())
    }

    private companion object {
        val WRITES = listOf(CoapCode.POST, CoapCode.PUT, CoapCode.DELETE, CoapCode.PATCH, CoapCode.IPATCH)
    }
}
