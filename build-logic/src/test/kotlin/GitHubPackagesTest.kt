import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.gradle.testkit.runner.BuildResult
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.io.TempDir
import java.io.File
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * A release that failed half way is run again, and GitHub Packages refuses a file it already has. So publishing
 * there skips every publication that is complete, uploads those that are absent, and names one that is there only
 * in part, whose version has to be deleted first.
 *
 * The repository here is a server on loopback that answers as GitHub Packages does: 409 for a file it has.
 */
class GitHubPackagesTest {
    @TempDir
    lateinit var directory: File

    private val files: MutableMap<String, ByteArray> = ConcurrentHashMap()

    /** Uploads whose path contains it fail with 500; null for none. */
    @Volatile
    private var broken: String? = null

    /** Questions for files whose path contains it are answered 503; null for none. */
    @Volatile
    private var unavailable: String? = null

    private val executor = Executors.newCachedThreadPool()
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
        executor = this@GitHubPackagesTest.executor
        createContext("/") { it.use(::answer) }
        start()
    }

    @AfterTest
    fun stopServer() {
        server.stop(0)
        executor.shutdownNow()
    }

    @Test
    fun aSecondRunSkipsWhatIsCompleteAndPublishesTheRest() {
        val module = Fixture(directory, "kcoap.kmp-jvm-library")
        broken = "/fixture-jvm/"

        val interrupted = module.publish().buildAndFail()
        // The JVM publication never got a file; the multiplatform one is complete.
        broken = null
        val resumed = module.publish().build()
        val repeated = module.publish().build()

        assertEquals(TaskOutcome.SUCCESS, interrupted.publication("KotlinMultiplatform"))
        assertEquals(TaskOutcome.FAILED, interrupted.publication("Jvm"))
        assertEquals(TaskOutcome.SKIPPED, resumed.publication("KotlinMultiplatform"))
        assertEquals(TaskOutcome.SUCCESS, resumed.publication("Jvm"))
        assertEquals(TaskOutcome.SKIPPED, repeated.publication("KotlinMultiplatform"))
        assertEquals(TaskOutcome.SKIPPED, repeated.publication("Jvm"))
        for (extension in listOf(".jar", "-sources.jar", ".pom", ".module")) {
            assertTrue("/dev/kcoap/fixture/fixture-jvm/1.0.0/fixture-jvm-1.0.0$extension" in files, "$extension of ${files.keys}")
        }
    }

    @Test
    fun aPublicationThatIsThereInPartFailsAndNamesWhatToDelete() {
        val module = Fixture(directory, "kcoap.kmp-jvm-library")
        broken = "fixture-jvm-1.0.0.module"

        module.publish().buildAndFail()
        broken = null
        val result = module.publish().buildAndFail()

        val failure = result.output.lines().first { "GitHub Packages has only a part of" in it }
        assertContains(failure, "GitHub Packages has only a part of dev.kcoap.fixture:fixture-jvm:1.0.0: it lacks ")
        assertContains(failure, "fixture-jvm-1.0.0.module")
        assertFalse("fixture-jvm-1.0.0.pom" in failure, failure)
    }

    @Test
    fun anAnswerThatIsNeitherYesNorNoIsNoReasonToDeleteAnything() {
        val module = Fixture(directory, "kcoap.kmp-jvm-library")
        module.publish().build()
        unavailable = "fixture-jvm-1.0.0.module"

        val result = module.publish().buildAndFail()

        assertContains(result.output, "GitHub Packages did not say whether it has fixture-jvm-1.0.0.module (503)")
        assertFalse("GitHub Packages has only a part of" in result.output, result.output)
    }

    private fun Fixture.publish() = runner(
        "publishAllPublicationsToGitHubPackagesRepository",
        "--continue",
        "--configuration-cache",
        "-Pkcoap.packages.url=http://127.0.0.1:${server.address.port}/",
        "-PGitHubPackagesUsername=someone",
        "-PGitHubPackagesPassword=secret",
    )

    private fun BuildResult.publication(name: String): TaskOutcome? =
        task(":publish${name}PublicationToGitHubPackagesRepository")?.outcome

    private fun answer(exchange: HttpExchange) {
        val path = exchange.requestURI.path
        val body = exchange.requestBody.readBytes()
        val status = when {
            exchange.requestHeaders.getFirst("Authorization")?.startsWith("Basic ") != true -> 401
            exchange.requestMethod != "PUT" && unavailable?.let { it in path } == true -> 503
            exchange.requestMethod != "PUT" -> if (path in files) 200 else 404
            broken?.let { it in path } == true -> 500
            "maven-metadata.xml" !in path && path in files -> 409
            else -> 201.also { files[path] = body }
        }
        val content = files[path].takeIf { status == 200 } ?: ByteArray(0)
        if (status == 401) exchange.responseHeaders.add("WWW-Authenticate", "Basic realm=\"packages\"")
        val hasBody = content.isNotEmpty() && exchange.requestMethod != "HEAD"
        exchange.sendResponseHeaders(status, if (hasBody) content.size.toLong() else -1)
        if (hasBody) exchange.responseBody.write(content)
    }
}
