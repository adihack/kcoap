import org.junit.jupiter.api.io.TempDir
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.measureTime

/**
 * A JVM test that hangs fails after JUnit's default timeout, which the tier plugins set, instead of holding a CI
 * job until the runner's own limit. It must end tests that an interrupt does not reach, such as one reading the
 * output of a process that says nothing, so JUnit runs each test on a thread it can give up.
 */
class TestTimeoutTest {
    @TempDir
    lateinit var directory: File

    @Test
    fun aTestThatIgnoresInterruptsFailsAtTheTimeout() {
        val module = Fixture(directory, "kcoap.kmp-jvm-library")
            .file(
                "src/jvmTest/kotlin/dev/kcoap/fixture/HangingTest.kt",
                """
                package dev.kcoap.fixture

                import kotlin.test.Test

                class HangingTest {
                    @Test
                    fun readsTheOutputOfASilentProcess() {
                        val process = ProcessBuilder("sleep", "300").start()
                        Runtime.getRuntime().addShutdownHook(Thread { process.destroyForcibly() })
                        process.inputStream.read()
                    }
                }
                """,
            )
            .buildScript(
                """
                tasks.withType<Test>().configureEach {
                    println("the default timeout: " + systemProperties["junit.jupiter.execution.timeout.default"])
                    systemProperty("junit.jupiter.execution.timeout.default", "2 s")
                }
                """,
            )

        lateinit var output: String
        val took = measureTime { output = module.runner("jvmTest").buildAndFail().output }

        assertContains(output, "the default timeout: 5 m")
        assertContains(output, "readsTheOutputOfASilentProcess() timed out after 2 seconds")
        assertTrue(took < 4.minutes, "the build waited for the process: $took")
    }
}
