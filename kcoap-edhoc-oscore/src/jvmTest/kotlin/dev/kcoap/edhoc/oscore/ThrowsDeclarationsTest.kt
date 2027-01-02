package dev.kcoap.edhoc.oscore

import dev.kcoap.cbor.Cbor
import dev.kcoap.cbor.CborReader
import dev.kcoap.coap.BodySource
import dev.kcoap.coap.CoapUri
import dev.kcoap.coap.client.CoapClient
import dev.kcoap.coap.client.EndpointResolver
import dev.kcoap.coap.client.RetryAfter
import dev.kcoap.coap.client.StreamedResponse
import dev.kcoap.coap.codec.CoapFormatException
import dev.kcoap.coap.codec.MessageCodec
import dev.kcoap.coap.codec.ReliableStreamDecoder
import dev.kcoap.coap.security.ClientMessageSecurity
import dev.kcoap.coap.security.MessageSecurityException
import dev.kcoap.coap.security.ProtectedRequest
import dev.kcoap.coap.security.ServerMessageSecurity
import dev.kcoap.coap.security.UnprotectedRequest
import dev.kcoap.coap.stack.CoapEndpoint
import dev.kcoap.common.KcoapException
import dev.kcoap.cose.CoseEncrypt0
import dev.kcoap.cose.CoseKey
import dev.kcoap.cose.CoseMac0
import dev.kcoap.cose.CoseSign1
import dev.kcoap.cose.Cwt
import dev.kcoap.cose.CwtClaimsSet
import dev.kcoap.cose.CwtValidator
import dev.kcoap.crypto.Aead
import dev.kcoap.crypto.AeadAuthenticationException
import dev.kcoap.crypto.keystore.JcaPrivateKey
import dev.kcoap.crypto.keystore.StoredPrivateKey
import dev.kcoap.crypto.x509.SubjectPublicKeyInfo
import dev.kcoap.crypto.x509.X509Certificate
import dev.kcoap.edhoc.AuthenticationCredential
import dev.kcoap.edhoc.CredentialIdentifier
import dev.kcoap.edhoc.CredentialResolver
import dev.kcoap.edhoc.EdhocError
import dev.kcoap.edhoc.EdhocInitiator
import dev.kcoap.edhoc.EdhocResponder
import dev.kcoap.edhoc.TrustedCredentials
import dev.kcoap.oscore.ClientContextResolver
import dev.kcoap.oscore.MutableSecurityContextRepository
import dev.kcoap.oscore.OscoreOptionValue
import dev.kcoap.oscore.SecurityContext
import dev.kcoap.oscore.SecurityContextRepository
import dev.kcoap.transport.ktor.KtorTcpListener
import dev.kcoap.transport.ktor.KtorTlsListener
import dev.kcoap.transport.ktor.KtorUdpTransport
import dev.kcoap.transport.ktor.websocket.server.KtorWebSocketListener
import java.io.File
import java.io.IOException
import java.lang.reflect.Constructor
import java.lang.reflect.Executable
import java.lang.reflect.Method
import java.lang.reflect.Modifier
import java.util.concurrent.CancellationException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.junit.jupiter.api.Assumptions.assumeFalse

/**
 * The `@Throws` lists of WP-D2, as docs/architecture.md ("Swift") and CHANGELOG.md give them, read back from the
 * class files. Kotlin/Native turns an exception into an `NSError` only for a function that lists its type, and ends
 * a Swift process for any other, so a list that loses an entry, or a new overload without one, is a crash on Apple
 * platforms. The common `@Throws` is `kotlin.jvm.Throws` on the JVM, which writes the same list into the method's
 * `throws` clause, so this test on the JVM sees what the Apple targets get. This module sees every module involved.
 *
 * Two of the tests find what is missing here: a function with a list that no test below reads, and one whose KDoc says
 * that it throws an exception of kcoap's and that lists none.
 */
class ThrowsDeclarationsTest {
    /** The list of the public suspend entry points: the root of the runtime failures, and the caller's cancellation. */
    private val runtimeFailures: Set<Class<*>> = setOf(KcoapException::class.java, CancellationException::class.java)

    /** The list of the message-security SPI: its signal between the layers, and the caller's cancellation. */
    private val spiFailures: Set<Class<*>> = setOf(MessageSecurityException::class.java, CancellationException::class.java)

    /** What fails for the peer's sake: every facade's exception, and the signals of the SPIs for a peer's bytes. */
    private val failuresOfAPeer: List<Class<*>> = listOf(
        KcoapException::class.java, MessageSecurityException::class.java, CoapFormatException::class.java,
        AeadAuthenticationException::class.java,
    )

    /**
     * The public methods of this class named [names]. A parameter of a value class, such as `CoapCode`, mangles the
     * JVM name with a hash (`request-vNWM5LQ`), so the name before the hash counts. The `name$default` bridges of
     * default arguments are left out, as Swift does not see them. Every name must have at least one method.
     */
    private fun Class<*>.methodsNamed(vararg names: String): List<Method> {
        val found = methods.filter {
            '$' !in it.name && it.kotlinName in names && Modifier.isPublic(it.modifiers) && !it.isSynthetic && !it.isBridge
        }
        assertEquals(names.toSet(), found.map { it.kotlinName }.toSet(), "$simpleName has a public method of each name")
        return found
    }

    private val Method.kotlinName: String get() = name.substringBefore('-')

    /** The constructors that callers see, without the synthetic one of default arguments. */
    private fun Class<*>.publicConstructors(): List<Executable> = constructors.filter { !it.isSynthetic }
        .also { assertTrue(it.isNotEmpty(), "$simpleName has a public constructor") }

    /** The functions and constructors whose list a test has compared. */
    private val compared = mutableSetOf<Executable>()

    private fun assertDeclares(expected: Set<Class<*>>, functions: List<Executable>) {
        for (function in functions) {
            assertEquals(expected, function.exceptionTypes.toSet(), "@Throws of ${function.signature}")
        }
        compared += functions
    }

    private val Executable.signature: String
        get() = "${declaringClass.name}.${name.substringAfterLast('.')}" +
            parameterTypes.joinToString(prefix = "(", postfix = ")") { it.simpleName }

    /** The public classes of every module by the dumps of their API, which leave out what is internal to kcoap. */
    private val publicClasses: List<Class<*>> by lazy {
        val declaration = Regex("""(?m)^public .*?(?:class|interface) (\S+/\S+)""")
        val names = moduleFiles("api") { it.name.endsWith(".api") && !it.name.endsWith(".klib.api") }
            // Suites for the tests of a crypto backend, which no application calls and this module does not see.
            .filter { it.name != "kcoap-crypto-testsuite.api" }
            .flatMap { dump -> declaration.findAll(dump.readText()) }
            .map { it.groupValues[1].replace('/', '.') }
            // What the default of an interface's function compiles to, with the list of the function itself.
            .filter { !it.endsWith("\$DefaultImpls") }
        assertTrue(names.size > 200, "${names.size} classes in the dumps")
        names.map { Class.forName(it, false, javaClass.classLoader) }
    }

    /** The files below [folder] of every kcoap module. A test of Gradle's runs in the folder of its module. */
    private fun moduleFiles(folder: String, isWanted: (File) -> Boolean): List<File> =
        File("..").listFiles { module -> module.name.startsWith("kcoap-") }.orEmpty()
            .flatMap { module -> File(module, folder).walk().filter { it.isFile && isWanted(it) } }

    /** The other tests here run on Android too, but these read the repository, which no phone has. */
    private fun assumeRepository() =
        assumeFalse(System.getProperty("java.vm.name") == "Dalvik", "Android has no repository to read")

    @Test
    fun everyFunctionWithAListIsComparedInThisClass() {
        assumeRepository()
        everyRequestPingAndDiscoverOfCoapClientListsKcoapExceptionAndCancellation()
        theBindFunctionsListKcoapExceptionIoExceptionAndCancellation()
        pingOfCoapEndpointListsKcoapExceptionAndCancellation()
        theEightEdhocStepsListKcoapExceptionAndCancellation()
        theEdhocOverCoapEntryPointsListKcoapExceptionAndCancellation()
        deriveAndOscoreContextListKcoapExceptionAndCancellation()
        coseMessagesAndTokensListKcoapExceptionAndCancellation()
        whatReadsBytesListsTheExceptionForMalformedOnes()
        whatAnApplicationPlugsInListsKcoapExceptionAndCancellation()
        theKeysOfAKeyStoreListKcoapException()
        coapUriParseAndResolveListIllegalArgumentException()
        theMessageSecurityOperationsListMessageSecurityExceptionAndCancellation()
        val withList = publicClasses.flatMap { it.declaredMethods.toList<Executable>() + it.declaredConstructors }
            .filter { Modifier.isPublic(it.modifiers) && !it.isSynthetic && it.exceptionTypes.isNotEmpty() }
            // The name of an internal function ends with "$" and its module's.
            .filter { it is Constructor<*> || '$' !in it.name }
        assertEquals(emptyList(), (withList - compared).map { it.signature }, "with a list that no test compares")
    }

    /**
     * An exception of kcoap's in the KDoc of a public function is one that a caller has to expect, so it belongs into
     * the function's list. An override has that of the member it overrides, and is left out.
     */
    @Test
    fun everyFunctionWhoseKdocThrowsAnExceptionOfKcoapListsOne() {
        assumeRepository()
        val names = publicClasses.filter { type -> failuresOfAPeer.any { it.isAssignableFrom(type) } }
            .map { it.simpleName }
        val documented = Regex("""/\*\*((?:(?!\*/)[\s\S])*)\*/\s*((?:@.*\n\s*)*)(.*(?:\n@Throws.*)?)""")
        val thrown = Regex("""@throws (?:[\w.]*\.)?(\w+)""")
        val missing = moduleFiles("src") { it.extension == "kt" && "Main${File.separator}" in it.path }.flatMap { file ->
            documented.findAll(file.readText()).mapNotNull { match ->
                val (kdoc, annotations, declaration) = match.destructured
                val isPublic = declaration.startsWith("public ") && " override " !in declaration
                val isThrowing = thrown.findAll(kdoc).any { it.groupValues[1] in names }
                val hasList = "@Throws" in annotations || "@Throws" in declaration
                "${file.name}: $declaration".takeIf { isPublic && isThrowing && !hasList }
            }
        }
        assertEquals(emptyList(), missing, "throwing by their KDoc, without a list")
    }

    @Test
    fun everyRequestPingAndDiscoverOfCoapClientListsKcoapExceptionAndCancellation() {
        val methods = CoapClient::class.java.methodsNamed(
            "request", "send", "get", "delete", "post", "put", "fetch", "patch", "ipatch", "ping", "discover",
            "download",
        )
        // Each of the seven method shortcuts has a CoapUri and a String overload, besides the others.
        assertTrue(methods.size >= 20, "${methods.size} overloads")
        val (ofText, ofUri) = methods.partition { it.parameterTypes.first() == String::class.java }
        // post and put have one for each kind of body.
        assertEquals(12, ofText.size, "each but request and send has an overload that parses its URI")
        assertDeclares(runtimeFailures, ofUri)
        assertDeclares(runtimeFailures, RetryAfter::class.java.methodsNamed("request"))
        assertDeclares(runtimeFailures, StreamedResponse::class.java.methodsNamed("toResponse"))
        // The overload parses, so it lists what CoapUri.parse does.
        assertDeclares(runtimeFailures + IllegalArgumentException::class.java, ofText)
    }

    /** A name without an address, and a socket that cannot be bound, such as one whose port is taken. */
    @Test
    fun theBindFunctionsListKcoapExceptionIoExceptionAndCancellation() {
        val expected = runtimeFailures + IOException::class.java
        assertDeclares(expected, KtorUdpTransport.Companion::class.java.methodsNamed("bind"))
        assertDeclares(expected, KtorTcpListener.Companion::class.java.methodsNamed("bind"))
        assertDeclares(expected, KtorTlsListener.Companion::class.java.methodsNamed("bind"))
        assertDeclares(
            setOf(IOException::class.java, CancellationException::class.java),
            KtorWebSocketListener.Companion::class.java.methodsNamed("start"),
        )
    }

    @Test
    fun pingOfCoapEndpointListsKcoapExceptionAndCancellation() {
        val methods = CoapEndpoint::class.java.methodsNamed("ping")
        assertEquals(1, methods.size, "ping(peer, custody)")
        assertDeclares(runtimeFailures, methods)
    }

    @Test
    fun theEightEdhocStepsListKcoapExceptionAndCancellation() {
        assertDeclares(
            runtimeFailures,
            EdhocInitiator::class.java.methodsNamed("createMessage1", "processMessage2", "createMessage3", "processMessage4"),
        )
        assertDeclares(
            runtimeFailures,
            EdhocResponder::class.java.methodsNamed("processMessage1", "createMessage2", "processMessage3", "createMessage4"),
        )
    }

    @Test
    fun theEdhocOverCoapEntryPointsListKcoapExceptionAndCancellation() {
        assertDeclares(runtimeFailures, EdhocClientHandshake::class.java.methodsNamed("run", "runCombined"))
        assertDeclares(runtimeFailures, EdhocServer::class.java.methodsNamed("completeCombined"))
        val installs = PeerSecurity::class.java.methodsNamed("install")
        assertEquals(2, installs.size, "install(peer, security) and install(client, server, security)")
        assertDeclares(runtimeFailures, installs)
        // The overloads for a client resolve the server's host. The others fail with nothing.
        val (ofClient, ofPeer) = PeerSecurity::class.java.methodsNamed("remove", "isProtected")
            .partition { it.parameterTypes.first() == CoapClient::class.java }
        assertEquals(setOf("remove", "isProtected"), ofClient.map { it.name }.toSet())
        assertDeclares(runtimeFailures, ofClient)
        assertDeclares(emptySet(), ofPeer)
    }

    @Test
    fun deriveAndOscoreContextListKcoapExceptionAndCancellation() {
        assertDeclares(runtimeFailures, SecurityContext.Companion::class.java.methodsNamed("derive"))
        assertDeclares(runtimeFailures, Class.forName("dev.kcoap.edhoc.oscore.OscoreFromEdhocKt").methodsNamed("oscoreContext"))
    }

    @Test
    fun coseMessagesAndTokensListKcoapExceptionAndCancellation() {
        assertDeclares(runtimeFailures, CoseSign1::class.java.methodsNamed("verify"))
        assertDeclares(runtimeFailures, CoseSign1.Companion::class.java.methodsNamed("sign"))
        assertDeclares(runtimeFailures, CoseMac0::class.java.methodsNamed("verify"))
        assertDeclares(runtimeFailures, CoseMac0.Companion::class.java.methodsNamed("create"))
        assertDeclares(runtimeFailures, CoseEncrypt0::class.java.methodsNamed("decrypt"))
        assertDeclares(runtimeFailures, CoseEncrypt0.Companion::class.java.methodsNamed("encrypt"))
        assertDeclares(runtimeFailures, Cwt::class.java.methodsNamed("sign", "mac"))
        assertDeclares(runtimeFailures, CwtValidator::class.java.methodsNamed("validate"))
    }

    /**
     * What these read is a peer's, or was stored, and may be anything: the one list that a malformed message must not
     * be missing in, since anybody could end a Swift process with it.
     */
    @Test
    fun whatReadsBytesListsTheExceptionForMalformedOnes() {
        val malformed: Set<Class<*>> = setOf(KcoapException::class.java)
        assertDeclares(malformed, Cbor::class.java.methodsNamed("decode", "decodeSequence"))
        assertDeclares(
            malformed,
            CborReader::class.java.methodsNamed(
                "peekType", "readInt", "readBytes", "readText", "readArrayHeader", "readMapHeader", "readTag",
                "readBool", "readNull", "readValue", "readEncodedItem", "skip",
            ),
        )
        assertDeclares(
            malformed,
            Class.forName("dev.kcoap.cbor.CborValueKt")
                .methodsNamed("asInt", "asLong", "asBytes", "asText", "asArray", "asMap"),
        )
        for (type in listOf(CoseSign1.Companion, CoseMac0.Companion, CoseEncrypt0.Companion, CwtClaimsSet.Companion)) {
            assertDeclares(malformed, type.javaClass.methodsNamed("decode"))
        }
        assertDeclares(malformed, CoseKey.Companion::class.java.methodsNamed("fromCbor"))
        assertDeclares(malformed, Cwt::class.java.methodsNamed("tagged", "untagged", "unverifiedClaims"))
        assertDeclares(malformed, X509Certificate.Companion::class.java.methodsNamed("parse"))
        assertDeclares(malformed, SubjectPublicKeyInfo.Companion::class.java.methodsNamed("decode"))
        assertDeclares(malformed, EdhocError.Companion::class.java.methodsNamed("decode"))
        assertDeclares(malformed, EdhocOverCoap::class.java.methodsNamed("parseRequest"))
        assertDeclares(malformed, OscoreOptionValue.Companion::class.java.methodsNamed("decode"))
        assertDeclares(malformed, TrustedCredentials::class.java.publicConstructors())
        assertDeclares(malformed, CredentialIdentifier.Kcwt::class.java.publicConstructors())
        assertDeclares(malformed, CredentialIdentifier.X509Chain::class.java.methodsNamed("endEntityCredential"))
        assertDeclares(malformed, AuthenticationCredential.Companion::class.java.methodsNamed("x509"))

        val noCredential: Set<Class<*>> = setOf(IllegalArgumentException::class.java)
        val (ofBytes, ofClaims) = AuthenticationCredential.Companion::class.java.methodsNamed("ccs", "cwt")
            .partition { it.parameterTypes.first() == ByteArray::class.java }
        assertDeclares(malformed + noCredential, ofBytes)
        assertDeclares(emptySet(), ofClaims)
        assertDeclares(malformed + noCredential, CredentialIdentifier.Kcwt::class.java.methodsNamed("credential"))
        assertDeclares(noCredential, CredentialIdentifier.Kccs::class.java.methodsNamed("credential"))

        // The signals of two SPIs, which are no KcoapException.
        val noMessage: Set<Class<*>> = setOf(CoapFormatException::class.java)
        assertDeclares(noMessage, MessageCodec::class.java.methodsNamed("decode"))
        assertDeclares(noMessage, ReliableStreamDecoder::class.java.methodsNamed("feed"))
        assertDeclares(
            setOf(AeadAuthenticationException::class.java, CancellationException::class.java),
            Aead::class.java.methodsNamed("decrypt"),
        )
    }

    /** An application calls those of kcoap from its own, such as a resolver that looks into its list first. */
    @Test
    fun whatAnApplicationPlugsInListsKcoapExceptionAndCancellation() {
        assertDeclares(runtimeFailures, CredentialResolver::class.java.methodsNamed("resolve"))
        assertDeclares(runtimeFailures, EndpointResolver::class.java.methodsNamed("resolve"))
        assertDeclares(runtimeFailures, ClientContextResolver::class.java.methodsNamed("contextFor"))
        assertDeclares(runtimeFailures, SecurityContextRepository::class.java.methodsNamed("find"))
        assertDeclares(runtimeFailures, MutableSecurityContextRepository::class.java.methodsNamed("addIfAbsent"))
        // What reads a file fails in ways of its own, which reach the client as the cause of a CoapException.
        assertDeclares(setOf(Exception::class.java), BodySource::class.java.methodsNamed("read"))
    }

    @Test
    fun theKeysOfAKeyStoreListKcoapException() {
        assertDeclares(runtimeFailures, StoredPrivateKey::class.java.methodsNamed("sign", "keyAgreement"))
        assertDeclares(runtimeFailures, JcaPrivateKey.Companion::class.java.methodsNamed("load"))
        assertDeclares(setOf(KcoapException::class.java), JcaPrivateKey.Companion::class.java.methodsNamed("of"))
    }

    /** URIs are often typed in, so Swift catches a malformed one: a mistake that only the functions that parse list. */
    @Test
    fun coapUriParseAndResolveListIllegalArgumentException() {
        assertDeclares(setOf(IllegalArgumentException::class.java), CoapUri.Companion::class.java.methodsNamed("parse"))
        assertDeclares(setOf(IllegalArgumentException::class.java), CoapUri::class.java.methodsNamed("resolve"))
    }

    /** Kotlin/Native requires every override, OSCORE's included, to keep the list of the member it overrides. */
    @Test
    fun theMessageSecurityOperationsListMessageSecurityExceptionAndCancellation() {
        val ofClient = ClientMessageSecurity::class.java.methodsNamed("protectRequest", "prepareBody", "cacheScope")
        assertDeclares(spiFailures, ofClient)
        assertDeclares(spiFailures, ProtectedRequest::class.java.methodsNamed("unprotectResponse"))
        assertDeclares(spiFailures, ProtectedRequest::class.java.methodsNamed("protectInSameContext"))
        assertDeclares(spiFailures, ServerMessageSecurity::class.java.methodsNamed("unprotectRequest"))
        assertDeclares(spiFailures, UnprotectedRequest::class.java.methodsNamed("protectResponse"))
        assertDeclares(spiFailures, UnprotectedRequest::class.java.methodsNamed("isCurrent"))
    }
}
