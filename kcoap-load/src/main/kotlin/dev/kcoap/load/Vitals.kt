package dev.kcoap.load

import com.sun.management.UnixOperatingSystemMXBean
import java.lang.management.ManagementFactory
import java.nio.file.Files
import java.nio.file.Path
import javax.management.ObjectName

/** What this process holds: the heap that survives a collection, threads and open descriptors. */
class Vitals private constructor(val heap: Long, val threads: Int, val descriptors: Long) {
    override fun toString(): String =
        "heap %.1f MB, %d threads, %d descriptors".format(heap / 1e6, threads, descriptors)

    companion object {
        private val system = ManagementFactory.getOperatingSystemMXBean()

        /** Takes what is reachable only: [System.gc] is a full collection with the JVM's defaults. */
        fun now(): Vitals {
            // The second one finds what cleaners and reference queues let go of after the first.
            repeat(2) {
                System.gc()
                Thread.sleep(50)
            }
            return Vitals(
                heap = ManagementFactory.getMemoryMXBean().heapMemoryUsage.used,
                threads = ManagementFactory.getThreadMXBean().threadCount,
                descriptors = (system as? UnixOperatingSystemMXBean)?.openFileDescriptorCount ?: -1,
            )
        }

        /** The live objects by class, the largest first: what to compare when the heap grows. */
        fun histogram(): String = diagnostic("gcClassHistogram")

        /** Every thread's stack, for work that does not end. */
        fun threadDump(): String = diagnostic("threadPrint")

        /** The datagrams Linux threw away because the buffer of the UDP socket on [port] was full, null elsewhere. */
        fun droppedAt(port: Int): Long? = listOf("/proc/net/udp", "/proc/net/udp6").map(Path::of).filter(Files::exists)
            .flatMap(Files::readAllLines)
            .map { it.trim().split(Regex("\\s+")) }
            .firstOrNull { it.getOrNull(1)?.endsWith(":%04X".format(port)) == true }
            ?.last()?.toLongOrNull()

        fun write(directory: Path, name: String, text: String) {
            Files.createDirectories(directory)
            Files.writeString(directory.resolve(name), text)
        }

        private fun diagnostic(operation: String): String = ManagementFactory.getPlatformMBeanServer().invoke(
            ObjectName("com.sun.management:type=DiagnosticCommand"),
            operation,
            arrayOf<Any?>(emptyArray<String>()),
            arrayOf(Array<String>::class.java.name),
        ) as String
    }
}
