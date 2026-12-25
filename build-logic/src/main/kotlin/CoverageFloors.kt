import kotlinx.kover.gradle.plugin.dsl.CoverageUnit
import kotlinx.kover.gradle.plugin.dsl.KoverProjectExtension
import org.gradle.api.GradleException
import org.gradle.api.Project
import org.gradle.kotlin.dsl.configure

/**
 * The least coverage a module must reach, in whole percent, with the tests it runs itself, or with those of the module
 * [testedBy] where its tests live there (kcoap-transport-ktor-websocket-server).
 *
 * [isTestSupport] marks a module that only tests use (kcoap-testkit, kcoap-crypto-testsuite): it has floors of its
 * own, but the total of the library leaves it out, so well-covered test helpers cannot hide untested library code.
 */
data class CoverageFloor(val line: Int, val branch: Int, val isTestSupport: Boolean, val testedBy: String?)

/**
 * The table in `gradle/coverage-floors.txt`: one line per module, `<module> <line> <branch>` and perhaps a mark,
 * `test-support` or `tested-by:<module>`, and one for the whole library, `total`. `scripts/coverage-summary` reads the same file. `#` starts a comment.
 *
 * The tier plugins check each module against its entry with the module's own `koverVerify`, and `kcoap.coverage`
 * checks the total. A module without an entry fails to configure, so a new module cannot come in unmeasured, and
 * so does an entry without a module, which a rename would leave behind.
 */
class CoverageFloors private constructor(private val floors: Map<String, CoverageFloor>) {
    /** The floors of [module], or of the whole library for [TOTAL]. */
    fun of(module: String): CoverageFloor = floors[module] ?: throw GradleException(
        "$module has no coverage floor. Add '$module 0 0' to $PATH, then set its floors with " +
            "./gradlew koverXmlReport -Pkcoap.tests=unit and scripts/coverage-summary --raise.",
    )

    /** Whether [module] is marked as one that only tests use; false for a module without an entry. */
    fun isTestSupport(module: String): Boolean = floors[module]?.isTestSupport == true

    /** Fails when the table names something that is none of [modules]. */
    fun requireOnly(modules: Set<String>) {
        val unknown = floors.keys + floors.values.mapNotNull { it.testedBy } - modules - TOTAL
        if (unknown.isNotEmpty()) {
            throw GradleException("$PATH names ${unknown.sorted().joinToString()}, which is no module of this build.")
        }
    }

    companion object {
        /** Where the table is, relative to the root project. */
        const val PATH: String = "gradle/coverage-floors.txt"

        /** The entry of the whole library, without its test-support modules. */
        const val TOTAL: String = "total"

        private const val TEST_SUPPORT = "test-support"
        private const val TESTED_BY = "tested-by:"

        /** Reads the table of [project]'s build. */
        fun of(project: Project): CoverageFloors {
            val file = project.isolated.rootProject.projectDirectory.file(PATH)
            // Through a provider, so that the configuration cache knows the build depends on the file.
            val text = project.providers.fileContents(file).asText.orNull ?: throw GradleException("$PATH is missing.")
            return parse(text)
        }

        private fun parse(text: String): CoverageFloors {
            val floors = linkedMapOf<String, CoverageFloor>()
            text.lines().forEachIndexed { index, line ->
                val fields = line.substringBefore('#').trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
                if (fields.isEmpty()) return@forEachIndexed
                fun fail(problem: String): Nothing = throw GradleException("$PATH:${index + 1}: $problem: '${line.trim()}'")
                if (fields.size !in 3..4) fail("expected '<module> <line> <branch> [<mark>]'")
                val percents = fields.subList(1, 3).map { field ->
                    field.toIntOrNull()?.takeIf { it in 0..100 } ?: fail("a floor is a whole number from 0 to 100")
                }
                val mark = fields.getOrNull(3)
                val testedBy = mark?.takeIf { it.startsWith(TESTED_BY) }?.removePrefix(TESTED_BY)
                if (mark != null && mark != TEST_SUPPORT && testedBy.isNullOrEmpty()) {
                    fail("a mark is '$TEST_SUPPORT' or '$TESTED_BY<module>'")
                }
                val floor = CoverageFloor(percents[0], percents[1], isTestSupport = mark == TEST_SUPPORT, testedBy)
                if (floors.put(fields[0], floor) != null) fail("a second entry for ${fields[0]}")
            }
            return CoverageFloors(floors)
        }
    }
}

/** Makes this project's `koverVerify` fail below [floor]; [subject] names what is measured in the failure. */
fun Project.enforceCoverageFloor(floor: CoverageFloor, subject: String) {
    val module = path
    floor.testedBy?.let { dependencies.add("kover", project(":$it")) }
    extensions.configure<KoverProjectExtension> {
        reports {
            // The other module's tests count, its code does not.
            if (floor.testedBy != null) filters { includes { projects.add(module) } }
            verify {
                rule("Line coverage of $subject") { minBound(floor.line, CoverageUnit.LINE) }
                rule("Branch coverage of $subject") { minBound(floor.branch, CoverageUnit.BRANCH) }
            }
        }
    }
}
