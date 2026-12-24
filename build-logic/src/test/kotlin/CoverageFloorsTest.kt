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
    fun anEntryWithoutAModuleFailsToConfigure() {
        val build = Fixture(directory, "base", "kcoap.coverage").include(":library")
            .file("library/build.gradle.kts", """plugins { id("kcoap.kmp-jvm-library") }""")
            .coverageFloors("total 90 80", "library 90 80", "renamed 90 80")

        val result = build.runner("help").buildAndFail()

        assertContains(result.output, "gradle/coverage-floors.txt names renamed, which is no module of this build")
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
