package dev.kcoap.coap

import dev.kcoap.coap.server.CoapResource
import dev.kcoap.coap.server.CoapServerConfig
import dev.kcoap.coap.server.ObservableResource
import dev.kcoap.coap.server.RequestContext
import dev.kcoap.coap.server.ResourceAttributes
import dev.kcoap.coap.stack.CoapException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

class DiscoveryTest {
    @Test
    fun rfc6690Section4WellKnownCoreListsTheDiscoverableResources() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server {
            get { CoapResponse.content("root") }
            resource("sensors") {
                attributes = ResourceAttributes(contentFormats = listOf(ContentFormat.LINK_FORMAT), title = "Sensor Index")
                get { CoapResponse.content("") }
                resource("temp") {
                    attributes = ResourceAttributes(
                        resourceTypes = listOf("temperature-c"),
                        interfaces = listOf("sensor"),
                        contentFormats = listOf(0, 50),
                        maximumSize = 64,
                        extra = listOf("foo" to "bar", "flag" to null),
                    )
                    observable()
                    get { CoapResponse.content("22") }
                }
                resource("hidden") {
                    discoverable = false
                    get { CoapResponse.content("") }
                }
            }
            resource("group") { resource("leaf") { put { CoapResponse.changed() } } }
        }
        val client = fixture.client()

        val document = client.get(fixture.uri(server, "/.well-known/core"))
        assertEquals(ContentFormat.LINK_FORMAT, document.contentFormat)
        assertEquals(
            "</>," +
                "</sensors>;title=\"Sensor Index\";ct=40," +
                "</sensors/temp>;rt=\"temperature-c\";if=\"sensor\";ct=\"0 50\";sz=64;obs;foo=\"bar\";flag," +
                "</group/leaf>",
            document.payloadAsText(),
        )
        val filtered = client.discover(fixture.uri(server), "rt=temperature-c")
        assertEquals(listOf("/sensors/temp"), filtered.map { it.target })
        assertTrue(filtered.single().isObservable)
        assertEquals(4, client.discover(CoapUri.parse(fixture.uri(server, "/anything"))).size)
    }

    /** RFC 6690 §2: a target is a URI reference, so whatever a name holds, the link must lead back to its resource. */
    @Test
    fun rfc6690Section2TheLinkOfAResourceWithAnyNameLeadsToIt() = runTest {
        val names = listOf(
            "living room", "a>b", "<a>", "50%", "50%25", "why?", "a#b", "a&b=c", "x,y;z=\"1\"", "back\\slash", "K\u00FCche",
            "\uD83D\uDE00 smile", "a:b", "...", "+",
        )
        val fixture = StackFixture(this)
        val server = fixture.server {
            for (name in names) {
                resource(name) {
                    get { CoapResponse.content(name) }
                    resource("sub $name") { get { CoapResponse.content("below $name") } }
                }
            }
        }
        val client = fixture.client()
        val uri = CoapUri.parse(fixture.uri(server))

        val links = client.discover(uri)
        assertEquals(
            names.flatMap { listOf(it, "below $it") },
            links.map { link -> client.get(assertNotNull(uri.resolveOrNull(link.target), link.target)).payloadAsText() },
        )
        assertEquals("/living%20room", links.first().target)
    }

    /** RFC 6690 §4.1: a client filters by the text it saw in a link, or by the name, which its URI carries decoded. */
    @Test
    fun rfc6690Section4_1HrefFiltersByTheEncodedAndTheDecodedTarget() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server {
            resource("living room") {
                attributes = ResourceAttributes(resourceTypes = listOf("light"))
                get { CoapResponse.content("") }
                resource("lamp") { get { CoapResponse.content("") } }
            }
            resource("living") { get { CoapResponse.content("") } }
        }
        val client = fixture.client()
        suspend fun found(query: String) = client.discover(fixture.uri(server), query).map { it.target }

        assertEquals(listOf("/living%20room"), found("href=/living%20room"))
        assertEquals(listOf("/living%20room"), found("href=/living room"))
        assertEquals(listOf("/living%20room", "/living%20room/lamp"), found("href=/living r*"))
        assertEquals(listOf("/living%20room", "/living%20room/lamp"), found("href=/living%20*"))
        assertEquals(listOf("/living%20room", "/living%20room/lamp", "/living"), found("href=/living*"))
        assertEquals(listOf("/living%20room"), found("rt=light"))
        assertEquals(emptyList(), found("href=/nothing"))
    }

    /** No Uri-Path is `..` (RFC 7252 §5.10.1) or longer than 255 bytes, so no link to such a resource could be used. */
    @Test
    fun rfc7252Section5_10_1AResourceNoRequestReachesIsNotListed() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server {
            for (name in listOf("..", ".", "n".repeat(256), "n".repeat(255))) resource(name) { get { CoapResponse.content("") } }
            resource("last") { get { CoapResponse.content("") } }
        }
        assertEquals(listOf("/" + "n".repeat(255), "/last"), fixture.client().discover(fixture.uri(server)).map { it.target })
    }

    @Test
    fun wellKnownCoreCanBeDisabledAndDiscoveryFailuresAreReported() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server(CoapServerConfig(wellKnownCore = false)) { }
        val client = fixture.client()

        val error = assertFailsWith<CoapException> { client.discover(fixture.uri(server)) }
        assertEquals(CoapException.Reason.BAD_RESPONSE, error.reason)

        val broken = fixture.server {
            resource(".well-known") { resource("core") { get { CoapResponse.content("<not link format") } } }
        }
        assertEquals(CoapException.Reason.BAD_RESPONSE, assertFailsWith<CoapException> { client.discover(fixture.uri(broken)) }.reason)
    }

    @Test
    fun rfc6690Section2AMalformedDocumentFromTheServerIsABadResponse() = runTest {
        val fixture = StackFixture(this)
        // The server's own document, as a peer that does not speak link format might send.
        val server = fixture.server(CoapServerConfig(wellKnownCore = false)) {
            resource(".well-known") {
                resource("core") { get { CoapResponse.content("</a>;rt=\"open", ContentFormat.LINK_FORMAT) } }
            }
        }
        val client = fixture.client()

        val error = assertFailsWith<CoapException> { client.discover(fixture.uri(server)) }
        assertEquals(CoapException.Reason.BAD_RESPONSE, error.reason)
        assertTrue("Unterminated quoted string" in error.message.orEmpty(), "says what is wrong: ${error.message}")
        // The parser's exception is kept, as the cause of the one exception the client throws.
        assertIs<IllegalArgumentException>(error.cause)
    }

    @Test
    fun aLargeDiscoveryDocumentGoesBlockwise() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server {
            repeat(80) { index -> resource("resource-number-$index") { get { CoapResponse.content("$index") } } }
        }
        val client = fixture.client()

        assertEquals(80, client.discover(fixture.uri(server)).size)
        assertTrue(fixture.traffic.any { it.message?.options?.block2?.more == true })
    }

    @Test
    fun theResourceTreeCanChangeAtRuntime() = runTest {
        val fixture = StackFixture(this)
        val server = fixture.server {
            resource("items") {
                post {
                    val name = "item${resource.children.size}"
                    resource.add(object : CoapResource(name) {
                        override suspend fun handleGet(context: RequestContext) = CoapResponse.content(name)
                        override suspend fun handleDelete(context: RequestContext): CoapResponse {
                            parent?.remove(this.name)
                            return CoapResponse.deleted()
                        }
                    })
                    CoapResponse.created("items", name)
                }
            }
        }
        val client = fixture.client()

        val created = client.post(fixture.uri(server, "/items"))
        assertEquals(CoapCode.CREATED, created.code)
        assertEquals(listOf("items", "item0"), created.options.locationPath)
        assertEquals("item0", client.get(fixture.uri(server, "/items/item0")).payloadAsText())
        assertEquals(CoapCode.DELETED, client.delete(fixture.uri(server, "/items/item0")).code)
        assertEquals(CoapCode.NOT_FOUND, client.get(fixture.uri(server, "/items/item0")).code)
    }

    @Test
    fun resourcesFormATree() {
        val root = object : CoapResource("") {}
        val a = root.add(object : CoapResource("a") {})
        val b = a.add(object : ObservableResource("b") {})
        assertEquals("/", root.path)
        assertEquals("/a/b", b.path)
        assertSame(b, root.find(listOf("a", "b")))
        assertNull(root.find(listOf("a", "c")))
        assertSame(a, b.parent)
        assertTrue(b.toString().contains("/a/b"))
        assertEquals(0, (b as ObservableResource).observerCount, "not attached to a server")
        b.notifyObservers()
        assertFailsWith<IllegalArgumentException> { a.add(b) }
        assertFailsWith<IllegalArgumentException> { root.add(object : CoapResource("a") {}) }
        assertFailsWith<IllegalArgumentException> { root.add(object : CoapResource("") {}) }
        assertFailsWith<IllegalArgumentException> { object : CoapResource("a/b") {} }
        assertNull(root.remove("missing"))
        assertSame(a, root.remove("a"))
        assertNull(a.parent)
        assertFalse(root.children.contains(a))
    }

    @Test
    fun resourceAttributesValidateAndRender() {
        val attributes = ResourceAttributes(title = "t")
        assertTrue(attributes.toString().contains("title"))
        assertFailsWith<IllegalArgumentException> { ResourceAttributes(contentFormats = listOf(70000)) }
        assertFailsWith<IllegalArgumentException> { ResourceAttributes(maximumSize = -1) }
        assertFailsWith<IllegalArgumentException> { ResourceAttributes(extra = listOf("href" to "x")) }
    }

    @Test
    fun resourceAttributesKeepCopiesOfTheirLists() {
        val types = mutableListOf("temperature-c")
        val interfaces = mutableListOf("sensor")
        val formats = mutableListOf(0)
        val extra = mutableListOf<Pair<String, String?>>("obs" to null)
        val attributes = ResourceAttributes(types, interfaces, formats, extra = extra)
        types += "other"
        interfaces.clear()
        // Changed after the checks ran, the given lists would otherwise break what init checked.
        formats += 70000
        extra += "href" to "x"

        assertEquals(listOf("temperature-c"), attributes.resourceTypes)
        assertEquals(listOf("sensor"), attributes.interfaces)
        assertEquals(listOf(0), attributes.contentFormats)
        assertEquals(listOf<Pair<String, String?>>("obs" to null), attributes.extra)
    }
}
