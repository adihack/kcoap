package dev.kcoap.devicetests

import android.app.Activity
import android.app.Instrumentation
import android.content.Context
import android.os.Build
import android.os.Bundle
import android.os.Process
import dev.kcoap.crypto.AeadAlgorithm
import dev.kcoap.crypto.KeyType
import dev.kcoap.crypto.SignatureAlgorithm
import dev.kcoap.crypto.backend.DefaultCryptoBackend
import java.io.PrintWriter
import java.io.StringWriter
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.engine.JupiterTestEngine
import org.junit.platform.engine.FilterResult
import org.junit.platform.engine.TestExecutionResult
import org.junit.platform.engine.discovery.DiscoverySelectors.selectClass
import org.junit.platform.engine.support.descriptor.MethodSource
import org.junit.platform.launcher.PostDiscoveryFilter
import org.junit.platform.launcher.TestExecutionListener
import org.junit.platform.launcher.TestIdentifier
import org.junit.platform.launcher.TestPlan
import org.junit.platform.launcher.core.LauncherConfig
import org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder
import org.junit.platform.launcher.core.LauncherFactory

/**
 * Runs the tests that the build listed in `tests.txt` (kcoap's jvm and common tests, and those of this app) on JUnit 5,
 * without those of `not-on-android.txt`, and reports them as `am instrument -r` prints tests:
 *
 * ```
 * adb shell am instrument -r -w [-e tests <part of a name>,...] dev.kcoap.devicetests/.DeviceTests
 * ```
 *
 * Many tests take a key of a type that Android has no provider for, and those are skipped; PlatformAlgorithmsTest says
 * which algorithms there have to be. It ends with `INSTRUMENTATION_CODE: -1` when every test passed or was skipped. An
 * exception that no test and no coroutine catches ends the process, as it does in an application, and there is no such
 * line then.
 */
class DeviceTests : Instrumentation() {
    private var only: List<String> = emptyList()

    /** The algorithms that no provider of this Android has: a test that fails for the want of one counts as skipped. */
    private val lacking: List<String> by lazy {
        val crypto = DefaultCryptoBackend()
        runBlocking {
            KeyType.entries.filterNot { crypto.supports(it) }.map { it.name } +
                AeadAlgorithm.entries.filterNot { crypto.supports(it) }.map { it.name } +
                SignatureAlgorithm.entries.filterNot { crypto.supports(it) }.map { it.name }
        }
    }

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        app = targetContext
        only = arguments?.getString("tests").orEmpty().split(',').filter { it.isNotEmpty() }
        start()
    }

    override fun onStart() {
        super.onStart()
        val report = Report()
        // Whatever goes wrong here has to end the instrumentation, or `am instrument` waits for ever.
        val outcome = runCatching { run(report) }
        val counts = "${report.passed} tests passed, ${report.failed} failed, ${report.skipped} skipped"
        val summary = "API level ${Build.VERSION.SDK_INT}: $counts"
        val failure = outcome.exceptionOrNull()?.let(::stackOf).orEmpty()
        val isGreen = outcome.isSuccess && report.failed.get() == 0 && report.passed.get() > 0
        finish(
            if (isGreen) Activity.RESULT_OK else Activity.RESULT_CANCELED,
            Bundle().apply { putString(REPORT_KEY_STREAMRESULT, "\n$summary\n$failure") },
        )
    }

    private fun lines(asset: String): List<String> =
        targetContext.assets.open(asset).bufferedReader().useLines { lines ->
            lines.map { it.substringBefore(' ') }.filter { it.isNotEmpty() && it[0] != '#' }.toList()
        }

    private fun run(report: Report) {
        val excluded = lines("not-on-android.txt").toSet()
        val classes = lines("tests.txt").filter { it !in excluded }
            .filter { name -> only.isEmpty() || only.any { it.substringBefore('#') in name } }
        val loaded = classes.mapNotNull { name ->
            try {
                // With its methods, whose types JUnit wants to see too.
                Class.forName(name).also { it.declaredMethods }
            } catch (e: Throwable) {
                report.failedToLoad(name, e)
                null
            }
        }
        val request = LauncherDiscoveryRequestBuilder.request()
            .selectors(loaded.map { selectClass(it) })
            .filters(
                PostDiscoveryFilter { test ->
                    val source = test.source.orElse(null) as? MethodSource
                    val name = source?.let { "${it.className}#${it.methodName}" }
                    val isWanted = name == null || only.none { '#' in it } || only.any { it in name }
                    val isMeant = isWanted && name !in excluded
                    FilterResult.includedIf(isMeant)
                },
            )
            // As the repository's build has it (KcoapBuild.kt), with less patience.
            .configurationParameter("junit.jupiter.execution.timeout.default", "3 m")
            .configurationParameter("junit.jupiter.execution.timeout.thread.mode.default", "SEPARATE_THREAD")
            .build()
        val launcher = LauncherFactory.create(
            LauncherConfig.builder()
                .enableTestEngineAutoRegistration(false).addTestEngines(JupiterTestEngine())
                .enablePostDiscoveryFilterAutoRegistration(false)
                .enableLauncherSessionListenerAutoRegistration(false)
                .enableLauncherDiscoveryListenerAutoRegistration(false)
                .enableTestExecutionListenerAutoRegistration(false)
                .build(),
        )
        launcher.execute(request, report)
        busyAfterTests()?.let { report.failedToRest(it) }
    }

    /**
     * What still runs when the tests are over, or null once the process rests. A connection that a test left open has
     * its selector spin here, since Android's uses poll(2), which reports a peer that has gone for ever. Nothing fails
     * of that by itself, but it slows down all tests that follow, and fails those that measure.
     */
    private fun busyAfterTests(): String? {
        repeat(10) {
            val before = Process.getElapsedCpuTime()
            Thread.sleep(1000)
            if (Process.getElapsedCpuTime() - before < 300) return null
        }
        val stacks = Thread.getAllStackTraces().filterKeys { it.state == Thread.State.RUNNABLE }
            .map { (thread, stack) -> "${thread.name}\n" + stack.joinToString("\n") { "\tat $it" } }
        return "Something still runs 10 s after the last test, perhaps the selector of a connection left open:\n" +
            stacks.joinToString("\n")
    }

    private inner class Report : TestExecutionListener {
        val passed = AtomicInteger()
        val failed = AtomicInteger()
        val skipped = AtomicInteger()
        private val current = AtomicInteger()
        private var count = 0L

        override fun testPlanExecutionStarted(plan: TestPlan) {
            count = plan.countTestIdentifiers { it.isTest }
        }

        override fun executionStarted(test: TestIdentifier) {
            if (test.isTest) send(START, test, isNext = true)
        }

        override fun executionSkipped(test: TestIdentifier, reason: String) {
            skipped.incrementAndGet()
            send(IGNORED, test, reason, isNext = true)
        }

        override fun executionFinished(test: TestIdentifier, result: TestExecutionResult) {
            val thrown = result.throwable.map(::stackOf).orElse("")
            when (result.status!!) {
                TestExecutionResult.Status.SUCCESSFUL -> if (test.isTest) {
                    passed.incrementAndGet()
                    send(OK, test)
                }
                TestExecutionResult.Status.ABORTED -> {
                    skipped.incrementAndGet()
                    send(ASSUMPTION_FAILED, test, result.throwable.map { it.message.orEmpty() }.orElse(""))
                }
                // A class too, whose @BeforeAll failed.
                TestExecutionResult.Status.FAILED -> {
                    val causes = generateSequence(result.throwable.orElse(null)) { it.cause }.toList()
                    val missing = lacking.firstOrNull { name -> causes.any { name in it.message.orEmpty() } }
                    if (missing != null) {
                        skipped.incrementAndGet()
                        send(ASSUMPTION_FAILED, test, "needs $missing")
                    } else {
                        failed.incrementAndGet()
                        send(FAILED, test, thrown)
                    }
                }
            }
        }

        fun failedToLoad(className: String, thrown: Throwable) {
            failed.incrementAndGet()
            send(FAILED, className, "class", stackOf(thrown))
        }

        fun failedToRest(what: String) {
            failed.incrementAndGet()
            send(FAILED, DeviceTests::class.java.name, "nothingRunsAfterTheTests", what)
        }

        private fun send(code: Int, test: TestIdentifier, stack: String = "", isNext: Boolean = false) {
            if (isNext) current.incrementAndGet()
            val source = test.source.orElse(null) as? MethodSource
            send(code, source?.className ?: test.legacyReportingName, test.displayName, stack)
        }

        /** The keys and codes that ddmlib and the Android Gradle plugin know from `am instrument -r`. */
        private fun send(code: Int, className: String, name: String, stack: String) = sendStatus(
            code,
            Bundle().apply {
                putString(REPORT_KEY_IDENTIFIER, "DeviceTests")
                putString("class", className)
                putString("test", name.removeSuffix("()"))
                putInt("numtests", count.toInt())
                putInt("current", current.get())
                if (stack.isNotEmpty()) putString("stack", stack)
            },
        )
    }

    private fun stackOf(thrown: Throwable): String =
        StringWriter().also { thrown.printStackTrace(PrintWriter(it)) }.toString()

    internal companion object {
        /** For the tests of this app, which JUnit creates. */
        lateinit var app: Context
            private set

        private const val START = 1
        private const val OK = 0
        private const val FAILED = -2
        private const val IGNORED = -3
        private const val ASSUMPTION_FAILED = -4
    }
}
