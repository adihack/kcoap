// Applied to the root project: one coverage report and one coverage rule for the whole library. Each module's own
// koverVerify checks the module, from its tier plugin; both take their floors from gradle/coverage-floors.txt
// (CoverageFloors.kt).
//
//   ./gradlew koverHtmlReport   -> build/reports/kover/html/index.html, and one per module
//   ./gradlew koverVerify       -> fails when a module, or the library, drops below its line or branch floor

plugins {
    id("org.jetbrains.kotlinx.kover")
}

val floors = CoverageFloors.of(project)
floors.requireOnly(subprojects.map { it.name }.toSet())

// Every module that applies Kover: each library module through its tier plugin, and kcoap-swift-smoke.
// kcoap-bom has no code and no Kover, so it stays out, and so do the modules that only tests use.
val aggregator = project
subprojects {
    val module = this
    if (floors.isTestSupport(module.name)) return@subprojects
    pluginManager.withPlugin("org.jetbrains.kotlinx.kover") {
        aggregator.dependencies.add("kover", module)
    }
}

enforceCoverageFloor(floors.of(CoverageFloors.TOTAL), "the whole library")
