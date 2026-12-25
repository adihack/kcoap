import org.junit.jupiter.api.io.TempDir
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContains

/** A module may ask only for exact versions of its libraries, so that kcoap needs no lock files (docs/releasing.md). */
class ExactVersionsTest {
    @TempDir
    lateinit var directory: File

    @Test
    fun anExactVersionResolves() {
        val result = fixtureWith("org.slf4j:slf4j-api:2.0.19").runner("resolve").build()

        assertContains(result.output, "slf4j-api-2.0.19.jar")
    }

    @Test
    fun aVersionRangeFailsTheBuild() {
        val result = fixtureWith("org.slf4j:slf4j-api:[2.0.18,2.0.19]").runner("resolve").buildAndFail()

        assertContains(result.output, "Could not resolve org.slf4j:slf4j-api:[2.0.18,2.0.19]")
        assertContains(result.output, "Resolution strategy disallows usage of dynamic versions")
    }

    private fun fixtureWith(library: String): Fixture = Fixture(directory, "kcoap.kmp-jvm-library").buildScript(
        """
        dependencies { add("jvmMainImplementation", "$library") }
        tasks.register("resolve") {
            val files: FileCollection = configurations.getByName("jvmRuntimeClasspath")
            doLast { println(files.files.map { it.name }) }
        }
        """,
    )
}
