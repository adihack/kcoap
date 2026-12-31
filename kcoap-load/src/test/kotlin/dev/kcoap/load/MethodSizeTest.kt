package dev.kcoap.load

import java.io.File
import java.io.PrintWriter
import java.io.StringWriter
import java.util.spi.ToolProvider
import java.util.zip.ZipFile
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * HotSpot never compiles a method with more than 8,000 bytes of bytecode (`-XX:+DontCompileHugeMethods`, the default):
 * it runs in the interpreter however often it is called. A suspending function gets there sooner than its source looks,
 * since every call that may suspend saves and restores the variables, and `CoapServer.answer` once did.
 */
class MethodSizeTest {
    @Test
    fun theCompilerTakesEveryMethodOfKcoap() {
        val classes = System.getProperty("java.class.path").split(File.pathSeparator).map(::File)
            .filter { it.isFile && it.name.startsWith("kcoap-") }
            .flatMap { jar ->
                ZipFile(jar).use { zip ->
                    // A class file smaller than the limit has no method beyond it.
                    zip.entries().asSequence().filter { it.name.endsWith(".class") && it.size > LIMIT }
                        .map { "jar:${jar.toURI()}!/${it.name}" }.toList()
                }
            }
        assertTrue(classes.any { it.endsWith("/CoapServer.class") }, "kcoap's classes are on the class path")

        val output = StringWriter()
        val printer = PrintWriter(output)
        val javap = ToolProvider.findFirst("javap").orElseThrow()
        assertEquals(0, javap.run(printer, printer, "-c", "-p", *classes.toTypedArray()))

        assertEquals(emptyList(), methodsBeyondTheLimit(output.toString()))
    }

    /** The methods in what javap prints whose last instruction starts beyond [LIMIT]. */
    private fun methodsBeyondTheLimit(listing: String): List<String> {
        val found = LinkedHashSet<String>()
        var type = ""
        var method = ""
        for (line in listing.lineSequence()) {
            val offset = INSTRUCTION.find(line)?.groupValues?.get(1)?.toInt()
            when {
                offset != null -> if (offset > LIMIT) found += "$type: $method"
                line.endsWith("{") -> type = line.removeSuffix(" {")
                line.startsWith("  ") && line.endsWith(";") -> method = line.trim()
            }
        }
        return found.toList()
    }

    private companion object {
        const val LIMIT = 8_000
        val INSTRUCTION = Regex("""^ +(\d+): [a-z]""")
    }
}
