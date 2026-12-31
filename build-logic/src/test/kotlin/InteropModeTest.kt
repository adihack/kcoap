import org.gradle.testkit.runner.BuildResult
import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.io.TempDir
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/**
 * Interop tests skip themselves without Docker or an image. `-Pkcoap.interop=required`, which `scripts/test
 * interop` sets, turns such a skip into a failure, and no run takes an interop result from an earlier one, since
 * Gradle cannot see the peer it came from; unit results stay cacheable.
 *
 * The file `image` in the fixture's directory stands for the image: its interop test skips itself without it, and
 * Gradle does not know that the test looks at it.
 */
class InteropModeTest {
    @TempDir
    lateinit var directory: File

    @Test
    fun aMissingImageSkipsByDefaultAndFailsWhereInteropIsRequired() {
        val module = moduleWithInteropTests()

        val optional = module.jvmTest("-Pkcoap.tests=interop").build()
        val required = module.jvmTest("-Pkcoap.tests=interop", "-Pkcoap.interop=required").buildAndFail()
        // A test that is skipped for another reason is none of this mode's business.
        val unitSkip = module.jvmTest("-Pkcoap.interop=required", "--tests", "*UnitTest*").build()
        directory.resolve("image").writeText("")
        val present = module.jvmTest("-Pkcoap.tests=interop", "-Pkcoap.interop=required").build()

        assertEquals(TaskOutcome.SUCCESS, optional.jvmTestOutcome)
        assertEquals(TaskOutcome.FAILED, required.jvmTestOutcome)
        assertContains(required.output, "2 interop tests of fixture did not run, and -Pkcoap.interop=required asks for every one")
        assertContains(required.output, "dev.kcoap.fixture.interop.PeerTest.talksToThePeer")
        assertContains(required.output, "dev.kcoap.fixture.PeerInteropTest.talksToThePeer")
        assertContains(required.output, "the image is missing")
        assertEquals(TaskOutcome.SUCCESS, unitSkip.jvmTestOutcome)
        assertEquals(TaskOutcome.SUCCESS, present.jvmTestOutcome)
    }

    @Test
    fun interopResultsAreNeverReusedWhileUnitResultsAre() {
        val module = moduleWithInteropTests()
        directory.resolve("image").writeText("")

        for (selection in listOf("interop", "all")) {
            module.jvmTest("-Pkcoap.tests=$selection", "--build-cache").build()
            assertEquals(TaskOutcome.SUCCESS, module.jvmTest("-Pkcoap.tests=$selection", "--build-cache").build().jvmTestOutcome, selection)
            directory.resolve("build/test-results").deleteRecursively()
            assertEquals(TaskOutcome.SUCCESS, module.jvmTest("-Pkcoap.tests=$selection", "--build-cache").build().jvmTestOutcome, selection)
        }

        module.jvmTest("-Pkcoap.tests=unit", "--build-cache").build()
        assertEquals(TaskOutcome.UP_TO_DATE, module.jvmTest("-Pkcoap.tests=unit", "--build-cache").build().jvmTestOutcome)
        directory.resolve("build/test-results").deleteRecursively()
        assertEquals(TaskOutcome.FROM_CACHE, module.jvmTest("-Pkcoap.tests=unit", "--build-cache").build().jvmTestOutcome)
    }

    @Test
    fun aModuleWithoutInteropTestsKeepsItsResults() {
        val module = Fixture(directory, "kcoap.kmp-jvm-library").file("src/jvmTest/kotlin/dev/kcoap/fixture/UnitTest.kt", UNIT_TEST)

        module.jvmTest().build()

        assertEquals(TaskOutcome.UP_TO_DATE, module.jvmTest().build().jvmTestOutcome)
    }

    @Test
    fun aModeThatIsUnknownOrHasNothingToRunFailsToConfigure() {
        val module = Fixture(directory, "kcoap.kmp-jvm-library")

        val unknown = module.runner("help", "-Pkcoap.interop=yes").buildAndFail()
        val nothing = module.runner("help", "-Pkcoap.interop=required", "-Pkcoap.tests=unit").buildAndFail()

        assertContains(unknown.output, "kcoap.interop must be required or optional, not 'yes'")
        assertContains(nothing.output, "kcoap.interop=required needs the interop tests, which kcoap.tests=unit leaves out")
    }

    /** kcoap builds with the configuration cache, so the mode must also work from a cached configuration. */
    private fun Fixture.jvmTest(vararg arguments: String) = runner("jvmTest", "--configuration-cache", *arguments)

    private val BuildResult.jvmTestOutcome: TaskOutcome? get() = task(":jvmTest")?.outcome

    private fun moduleWithInteropTests(): Fixture = Fixture(directory, "kcoap.kmp-jvm-library")
        .file("src/jvmTest/kotlin/dev/kcoap/fixture/UnitTest.kt", UNIT_TEST)
        // The two ways to name an interop test: an interop package, and Interop in the class name. The first skips
        // its whole class, as most of kcoap's do, the second a single test.
        .file(
            "src/jvmTest/kotlin/dev/kcoap/fixture/interop/PeerTest.kt",
            """
            package dev.kcoap.fixture.interop

            import org.junit.jupiter.api.Assumptions.assumeTrue
            import org.junit.jupiter.api.BeforeAll
            import org.junit.jupiter.api.TestInstance
            import kotlin.test.Test

            @TestInstance(TestInstance.Lifecycle.PER_CLASS)
            class PeerTest {
                @BeforeAll
                fun requirePeer() = assumeTrue(java.io.File("image").exists(), "the image is missing")

                @Test
                fun talksToThePeer() = Unit
            }
            """,
        )
        .file(
            "src/jvmTest/kotlin/dev/kcoap/fixture/PeerInteropTest.kt",
            """
            package dev.kcoap.fixture

            import org.junit.jupiter.api.Assumptions.assumeTrue
            import kotlin.test.Test

            class PeerInteropTest {
                @Test
                fun talksToThePeer() = assumeTrue(java.io.File("image").exists(), "the image is missing")
            }
            """,
        )

    private companion object {
        const val UNIT_TEST = """
            package dev.kcoap.fixture

            import org.junit.jupiter.api.Assumptions.assumeTrue
            import kotlin.test.Test
            import kotlin.test.assertEquals

            class UnitTest {
                @Test
                fun one() = assertEquals(1, common())

                @Test
                fun needsABrowser() = assumeTrue(false, "no browser")
            }
        """
    }
}
