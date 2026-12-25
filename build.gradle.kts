plugins {
    id("kcoap.coverage")
    id("kcoap.docs")
}

useSettingsRepositoriesForNodeJs()

// kotlinNpmInstall (js), kotlinWasmToolingSetup and kotlinWasmNpmInstall (wasmJs) each run yarn 1, which is not safe to
// run twice at once on one package cache. On a CI runner, whose cache starts cold, an overlap left build/js/node_modules
// without mocha, and every jsNodeTest failed with "Cannot find node module mocha/bin/mocha" (CI runs 42230744679 and
// 42289764293 for the last one, 51703870863 for the tooling; runs where they ran one after the other passed).
val yarnRuns = listOf("kotlinNpmInstall", "kotlinWasmToolingSetup", "kotlinWasmNpmInstall")
yarnRuns.forEachIndexed { index, run ->
    tasks.matching { it.name == run }.configureEach { mustRunAfter(tasks.matching { it.name in yarnRuns.take(index) }) }
}
