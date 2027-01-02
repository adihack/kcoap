package dev.kcoap.oscore

import dev.kcoap.crypto.backend.DefaultCryptoBackend
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.util.concurrent.TimeUnit
import kotlin.io.path.ExperimentalPathApi
import kotlin.io.path.createTempDirectory
import kotlin.io.path.deleteRecursively
import kotlin.io.path.listDirectoryEntries
import kotlin.io.path.name
import kotlin.io.path.readText
import kotlin.io.path.writeText
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The durable store that kcoap-oscore's README gives for the JVM and Android, on real files: applications copy it, and a
 * mistake in it is a nonce used twice after a restart (RFC 8613 Appendix B.1.1).
 */
@OptIn(ExperimentalPathApi::class)
class FileSequenceNumberStoreTest {
    private val directory: Path = createTempDirectory("kcoap-sequence-numbers")

    /** Windows may hold the files of a killed process a moment longer than the process lives, so this tries again. */
    @AfterTest
    fun deleteFiles() {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20)
        while (true) {
            try {
                return directory.deleteRecursively()
            } catch (e: IOException) {
                if (System.nanoTime() > deadline) throw e
                Thread.sleep(50)
            }
        }
    }

    @Test
    fun theReadmeAndTheAndroidSampleHaveTheStoreTestedHere() {
        val readme = readmeAfter("```kotlin\nclass FileSequenceNumberStore")
        val tested = File("src/jvmTest/kotlin/dev/kcoap/oscore/FileSequenceNumberStore.kt").readText()
        val sample = File("../samples/android-consumer/app/src/main/kotlin/dev/kcoap/sample/android")
            .resolve("FileSequenceNumberStore.kt")
        assertEquals(codeOf(tested), withoutComments(readme), "kcoap-oscore/README.md")
        assertEquals(codeOf(tested), codeOf(sample.readText()), sample.path)
    }

    /** `PosixSequenceNumberStoreTest` runs that one, on the native targets, where a test does not find the README. */
    @Test
    fun theReadmeHasTheNativeStoreThatItsOwnTestRuns() {
        val tested = File("src/nativeTest/kotlin/dev/kcoap/oscore/PosixSequenceNumberStore.kt").readText()
        val readme = readmeAfter("class PosixSequenceNumberStore")
        assertEquals(withoutComments(tested.substringAfter("class PosixSequenceNumberStore")), withoutComments(readme))
    }

    @Test
    fun aNewStoreOnTheSameDirectoryHasTheValues() = runBlocking {
        val store = FileSequenceNumberStore(directory)
        assertNull(store.load("sid=01,rid="))
        store.store("sid=01,rid=", 0)
        store.store("sid=01,rid=", SecurityContext.MAX_SEQUENCE_NUMBER + 1)
        store.store("sid=,rid=01", 64)

        val reopened = FileSequenceNumberStore(directory)
        assertEquals(SecurityContext.MAX_SEQUENCE_NUMBER + 1, reopened.load("sid=01,rid="))
        assertEquals(64, reopened.load("sid=,rid=01"))
    }

    @Test
    fun aWriteThatACrashInterruptedChangesNothing() = runBlocking {
        FileSequenceNumberStore(directory).store(parameters.name, 128)
        directory.resolve("${parameters.name}.seq.tmp").writeText("19")

        val reopened = FileSequenceNumberStore(directory)
        assertEquals(128, reopened.load(parameters.name))
        reopened.store(parameters.name, 192)
        assertEquals(192, reopened.load(parameters.name))
        assertEquals(listOf("${parameters.name}.seq"), directory.listDirectoryEntries().map { it.name })
    }

    @Test
    fun aDamagedFileIsNoNewContext() = runBlocking {
        directory.resolve("${parameters.name}.seq").writeText("")
        assertIs<NumberFormatException>(assertNotDerived { derive(FileSequenceNumberStore(directory)) })
        assertEquals("", directory.resolve("${parameters.name}.seq").readText())
    }

    @Test
    fun withoutItsDirectoryNoContextIsDerivedAndNoNumberHandedOut() = runBlocking {
        val gone = directory.resolve("gone")
        assertIs<NoSuchFileException>(assertNotDerived { derive(FileSequenceNumberStore(gone)) })

        Files.createDirectory(gone)
        val context = derive(FileSequenceNumberStore(gone))
        gone.deleteRecursively()
        assertFailsWith<Exception> { context.takeSequenceNumber() }
        Unit
    }

    @Test
    fun contextsThatShareADirectoryKeepTheirOwnNumbers() = runBlocking {
        val store = FileSequenceNumberStore(directory)
        val all = (1..8).map { id ->
            SecurityContextParameters(secret, senderId = byteArrayOf(id.toByte()), recipientId = ByteArray(0))
        }
        val taken = all.map { each ->
            async {
                val context = SecurityContext.derive(each, DefaultCryptoBackend(), store, persistInterval = 3)
                List(20) { context.takeSequenceNumber() }
            }
        }.awaitAll()
        taken.forEach { assertEquals((0L until 20).toList(), it) }
        all.forEach { assertEquals(21, store.load(it.name)) }
    }

    /** What the store is for: a process that is killed at any point, and started again on the same directory. */
    @Test
    fun aKilledProcessNeverUsesANumberAgain() {
        val used = (0 until RUNS).flatMap { run ->
            val output = directory.resolve("run-$run.txt")
            val process = ProcessBuilder(
                File(System.getProperty("java.home"), "bin/java").path, "-Xmx64m", "-XX:TieredStopAtLevel=1",
                "-cp", System.getProperty("java.class.path"), NumberTaker::class.java.name, directory.toString(),
            ).redirectOutput(output.toFile()).redirectError(ProcessBuilder.Redirect.INHERIT).start()
            try {
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(60)
                while (numbersIn(output).size < 50 + 13 * run) {
                    assertTrue(process.isAlive, "run $run ended by itself")
                    assertTrue(System.nanoTime() < deadline, "run $run took only ${numbersIn(output).size} numbers")
                    Thread.sleep(5)
                }
            } finally {
                process.destroyForcibly()
                assertTrue(process.waitFor(10, TimeUnit.SECONDS), "run $run does not end")
            }
            numbersIn(output)
        }
        val again = used.zipWithNext().filter { (one, next) -> next <= one }
        assertEquals(emptyList(), again, "numbers used again")
    }

    /** The numbers a [NumberTaker] wrote. The kill may have cut the last line off. */
    private fun numbersIn(output: Path): List<Long> =
        output.readText().substringBeforeLast('\n', "").lines().filter { it.isNotEmpty() }.map { it.toLong() }

    /** Takes sequence numbers until it is killed, and prints each. */
    internal object NumberTaker {
        @JvmStatic
        fun main(args: Array<String>): Unit = runBlocking {
            val context = derive(FileSequenceNumberStore(Path.of(args.single())))
            while (true) {
                println(context.takeSequenceNumber())
                System.out.flush()
            }
        }
    }

    private companion object {
        /** Many, since a wrong limit shows only when the kill comes after the numbers just below it. */
        const val RUNS = 8

        val secret = ByteArray(16) { it.toByte() }
        val parameters = SecurityContextParameters(secret, senderId = byteArrayOf(1), recipientId = ByteArray(0))

        suspend fun derive(store: SequenceNumberStore): SecurityContext =
            SecurityContext.derive(parameters, DefaultCryptoBackend(), store, persistInterval = 3)

        /** What the README has after [start], up to the end of the example. */
        fun readmeAfter(start: String): String =
            File("README.md").readText().substringAfter(start).substringBefore("```")

        /** The class in the Kotlin [file], without its comments. */
        fun codeOf(file: String): String =
            withoutComments(file.substringAfter("internal class FileSequenceNumberStore"))

        fun withoutComments(code: String): String =
            code.lines().map { it.substringBefore("//").trimEnd() }.filter { it.isNotEmpty() }.joinToString("\n")
    }
}
