import org.gradle.testkit.runner.TaskOutcome
import org.junit.jupiter.api.io.TempDir
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/**
 * Every module has a line and a branch floor in gradle/coverage-floors.txt, which its own koverVerify checks, and
 * the root project checks the total of all modules but the test-support ones.
 *
 * The fixture's code has three lines with one branch point each way; its test takes the `true` side only, so two
 * of three lines and one of two branches are covered.
 */
class CoverageFloorsTest {
    @TempDir
    lateinit var directory: File

    @Test
    fun aModuleAtItsFloorsPassesKoverVerify() {
        val module = halfCovered().coverageFloors("# module line branch", "", "fixture 66 50")

        val result = module.runner("koverVerify").build()

        assertEquals(TaskOutcome.SUCCESS, result.task(":koverVerify")?.outcome)
    }

    @Test
    fun aModuleBelowItsBranchFloorFailsKoverVerify() {
        val module = halfCovered().coverageFloors("fixture 66 51")

        val result = module.runner("koverVerify").buildAndFail()

        assertContains(result.output, "Rule 'Branch coverage of fixture' violated")
        assertFalse(result.output.contains("Rule 'Line coverage of fixture' violated"), result.output)
    }

    @Test
    fun aModuleBelowItsLineFloorFailsKoverVerify() {
        val module = halfCovered().coverageFloors("fixture 67 50")

        val result = module.runner("koverVerify").buildAndFail()

        assertContains(result.output, "Rule 'Line coverage of fixture' violated")
        assertFalse(result.output.contains("Rule 'Branch coverage of fixture' violated"), result.output)
    }

    @Test
    fun aModuleWithoutAnEntryFailsToConfigure() {
        val module = Fixture(directory, "kcoap.kmp-library").coverageFloors("other 90 80")

        val result = module.runner("help").buildAndFail()

        assertContains(result.output, "fixture has no coverage floor")
        assertContains(result.output, "gradle/coverage-floors.txt")
    }

    @Test
    fun aMalformedEntryFailsToConfigureAndNamesItsLine() {
        val malformed = listOf(
            "fixture 90",
            "fixture 90 eighty",
            "fixture 90 101",
            "fixture 90 80 testsupport",
            "fixture 90 80 tested-by:",
            "fixture 90 80\nfixture 91 80",
        )
        for (entry in malformed) {
            val module = Fixture(directory, "kcoap.kmp-library").coverageFloors("# floors", entry)

            val result = module.runner("help").buildAndFail()

            assertContains(result.output, "gradle/coverage-floors.txt:${1 + entry.lines().size}: ", message = entry)
        }
    }

    @Test
    fun theTotalLeavesOutTestSupportModulesAndFailsBelowItsFloor() {
        val build = Fixture(directory, "base", "kcoap.coverage")
            .include(":library", ":support")
            .file("library/build.gradle.kts", """plugins { id("kcoap.kmp-jvm-library") }""")
            .file("library/src/commonMain/kotlin/dev/kcoap/library/Sign.kt", SIGN.replace("fixture", "library"))
            .file(
                "library/src/commonTest/kotlin/dev/kcoap/library/SignTest.kt",
                SIGN_TEST.replace("fixture", "library").replace("sign(1)", "sign(1) + sign(0)"),
            )
            // No test covers any of it.
            .file("support/build.gradle.kts", """plugins { id("kcoap.kmp-jvm-library") }""")
            .file("support/src/commonMain/kotlin/dev/kcoap/support/Sign.kt", SIGN.replace("fixture", "support"))

        build.coverageFloors("total 100 100", "library 100 100", "support 0 0 test-support")
        val leftOut = build.runner(":koverVerify").build()
        build.coverageFloors("total 100 100", "library 100 100", "support 0 0")
        val counted = build.runner(":koverVerify").buildAndFail()

        assertEquals(TaskOutcome.SUCCESS, leftOut.task(":koverVerify")?.outcome)
        assertContains(counted.output, "Rule 'Line coverage of the whole library' violated")
        assertContains(counted.output, "Rule 'Branch coverage of the whole library' violated")
    }

    @Test
    fun aModuleTestedByAnotherIsMeasuredWithThatModulesTestsAndAlone() {
        val build = Fixture(directory, "base")
            .include(":server", ":client")
            // No test of its own.
            .file("server/build.gradle.kts", """plugins { id("kcoap.kmp-jvm-library") }""")
            .file("server/src/commonMain/kotlin/dev/kcoap/server/Sign.kt", SIGN.replace("fixture", "server"))
            .file(
                "client/build.gradle.kts",
                """
                plugins { id("kcoap.kmp-jvm-library") }
                kotlin { sourceSets.commonTest.dependencies { implementation(project(":server")) } }
                """,
            )
            // Untested code of the module with the tests, which must not count for the other.
            .file("client/src/commonMain/kotlin/dev/kcoap/client/Sign.kt", SIGN.replace("fixture", "client"))
            .file("client/src/commonTest/kotlin/dev/kcoap/server/SignTest.kt", SIGN_TEST.replace("fixture", "server"))

        build.coverageFloors("server 66 50 tested-by:client", "client 0 0")
        val measured = build.runner(":server:koverVerify").build()
        build.coverageFloors("server 67 51 tested-by:client", "client 0 0")
        val below = build.runner(":server:koverVerify").buildAndFail()
        build.coverageFloors("server 1 1", "client 0 0")
        val unmarked = build.runner(":server:koverVerify").buildAndFail()

        assertEquals(TaskOutcome.SUCCESS, measured.task(":server:koverVerify")?.outcome)
        for (result in listOf(below, unmarked)) {
            assertContains(result.output, "Rule 'Line coverage of server' violated")
            assertContains(result.output, "Rule 'Branch coverage of server' violated")
        }
    }

    @Test
    fun anEntryWithoutAModuleFailsToConfigure() {
        val build = Fixture(directory, "base", "kcoap.coverage").include(":library")
            .file("library/build.gradle.kts", """plugins { id("kcoap.kmp-jvm-library") }""")
            .coverageFloors("total 90 80", "library 90 80", "renamed 90 80")

        val result = build.runner("help").buildAndFail()
        build.coverageFloors("total 90 80", "library 90 80 tested-by:moved")
        val tests = build.runner("help").buildAndFail()

        assertContains(result.output, "gradle/coverage-floors.txt names renamed, which is no module of this build")
        assertContains(tests.output, "gradle/coverage-floors.txt names moved, which is no module of this build")
    }

    private fun halfCovered(): Fixture = Fixture(directory, "kcoap.kmp-jvm-library")
        .file("src/commonMain/kotlin/dev/kcoap/fixture/Common.kt", SIGN)
        .file("src/commonTest/kotlin/dev/kcoap/fixture/SignTest.kt", SIGN_TEST)

    private companion object {
        val SIGN = """
            package dev.kcoap.fixture

            public fun sign(value: Int): Int {
                if (value > 0)
                    return 1
                return 0
            }
        """.trimIndent()

        val SIGN_TEST = """
            package dev.kcoap.fixture

            import kotlin.test.Test
            import kotlin.test.assertEquals

            class SignTest {
                @Test
                fun positive() = assertEquals(1, sign(1))
            }
        """.trimIndent()
    }
}
