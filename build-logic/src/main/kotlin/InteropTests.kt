import org.gradle.api.GradleException
import org.gradle.api.Project
import org.gradle.api.Task
import org.gradle.api.file.FileTree
import org.gradle.api.tasks.testing.Test
import org.gradle.api.tasks.testing.TestDescriptor
import org.gradle.api.tasks.testing.TestListener
import org.gradle.api.tasks.testing.TestResult
import org.gradle.kotlin.dsl.withType

/** Interop tests are named *Interop* or live in an `interop` package. */
internal val INTEROP_TEST_PATTERNS = listOf("*Interop*", "*.interop.*")

/** Whether [INTEROP_TEST_PATTERNS] match the class [className]. */
private fun isInteropClass(className: String): Boolean = "Interop" in className || ".interop." in className

/**
 * What the interop tests need beyond the other tests, whose [selection] is `kcoap.tests`:
 *
 * - **`-Pkcoap.interop=required`** fails the build when an interop test did not run. Without Docker or an image the
 *   tests skip themselves, which suits `./gradlew check` on any machine but would leave CI's interop job, and a
 *   release that relies on it, green without a cross-test. `scripts/test interop` sets it, so CI does. The default,
 *   `optional`, keeps the skips.
 * - **Their results are never reused.** They depend on Docker and on what the images hold, which Gradle cannot see,
 *   so a test task that runs interop tests is never up to date and never comes from the build cache. A unit run,
 *   and a module without interop tests, keeps both.
 */
internal fun Project.configureInteropTests(selection: String) {
    val required = when (val mode = providers.gradleProperty("kcoap.interop").getOrElse("optional")) {
        "required" -> true
        "optional" -> false
        else -> error("kcoap.interop must be required or optional, not '$mode'")
    }
    if (selection == "unit") {
        check(!required) { "kcoap.interop=required needs the interop tests, which kcoap.tests=unit leaves out" }
        return
    }
    val module = name
    tasks.withType<Test>().configureEach {
        outputs.cacheIf("interop results depend on Docker and its images") { !it.runsInteropTests() }
        outputs.upToDateWhen { !it.runsInteropTests() }
        if (required) {
            val skipped = SkippedInteropTests()
            addTestListener(skipped)
            doLast { skipped.failIfAny(module) }
        }
    }
}

/** Whether the compiled tests of this test task include an interop class. */
private fun Task.runsInteropTests(): Boolean {
    val classes: FileTree = (this as Test).testClassesDirs.asFileTree
    var found = false
    classes.visit {
        if (!isDirectory && isInteropClass(relativePath.segments.joinToString("."))) {
            found = true
            stopVisiting()
        }
    }
    return found
}

/** Collects the interop tests that skipped themselves, with the assumption that failed. */
private class SkippedInteropTests : TestListener {
    private val skipped = mutableListOf<String>()

    override fun beforeSuite(suite: TestDescriptor) = Unit

    override fun beforeTest(testDescriptor: TestDescriptor) = Unit

    override fun afterSuite(suite: TestDescriptor, result: TestResult) = Unit

    override fun afterTest(testDescriptor: TestDescriptor, result: TestResult) {
        val className = testDescriptor.className ?: return
        if (result.resultType != TestResult.ResultType.SKIPPED || !isInteropClass(className)) return
        val reason = result.assumptionFailure?.details?.message?.let { ": $it" }.orEmpty()
        synchronized(skipped) { skipped += "$className.${testDescriptor.name}$reason" }
    }

    fun failIfAny(module: String) {
        val tests = synchronized(skipped) { skipped.sorted() }
        if (tests.isEmpty()) return
        throw GradleException(
            "${tests.size} interop tests of $module did not run, and -Pkcoap.interop=required asks for every one. " +
                "Docker or an image is missing; scripts/test images builds the images (interop/README.md):\n  " +
                tests.take(SHOWN).joinToString("\n  ") + if (tests.size > SHOWN) "\n  and ${tests.size - SHOWN} more" else "",
        )
    }

    private companion object {
        /** Tests named in the failure; the test report lists them all. */
        const val SHOWN = 20
    }
}
