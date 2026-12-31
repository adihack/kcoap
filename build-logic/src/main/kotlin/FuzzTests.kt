import org.gradle.api.Project
import org.gradle.api.tasks.testing.Test
import org.gradle.kotlin.dsl.withType

/**
 * What `LongFuzzTest` reads: how many rounds it runs, and from which seed on. `AccumulatedVectorsJvmTest` of
 * kcoap-crypto-pq reads whether the first is there, and then runs all its vectors.
 */
private val FUZZ_PROPERTIES = listOf("kcoap.fuzz", "kcoap.fuzz.seed")

/**
 * Passes `-Pkcoap.fuzz=<rounds>` and `-Pkcoap.fuzz.seed=<seed>` on to the tests. `LongFuzzTest` is skipped without
 * (docs/testing.md, "Fuzzing a running client and server").
 *
 * The result of such a run is never reused. Without a seed the rounds start at the clock's value, which Gradle cannot
 * see: the nightly workflow, whose build cache outlives the night, would get the result of the night before.
 */
internal fun Project.configureFuzzTests() {
    val given = FUZZ_PROPERTIES.mapNotNull { name -> providers.gradleProperty(name).orNull?.let { name to it } }
    if (given.isEmpty()) return
    tasks.withType<Test>().configureEach {
        given.forEach { (name, value) -> systemProperty(name, value) }
        outputs.cacheIf("the seeds of LongFuzzTest come from the clock") { false }
        outputs.upToDateWhen { false }
    }
}
