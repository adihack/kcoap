import org.gradle.api.artifacts.component.ModuleComponentIdentifier

// Lists the libraries that applications get with kcoap: what the published modules bring at run time, on every target,
// for scripts/check-vulnerabilities. An init script, since no build of kcoap needs it:
//
//   ./gradlew -I gradle/shipped-dependencies.init.gradle.kts --no-configuration-cache shippedDependencies
//
// Each module writes build/shipped-dependencies.txt: a line per library, "group:name:version", followed by a tab and
// the path of its file when that file contains OpenSSL, whose version no metadata names.
allprojects {
    val classpath = Regex("(jvm|js|wasmJs)RuntimeClasspath|(linux|ios|macos)[A-Za-z0-9]+CompileKlibraries")

    pluginManager.withPlugin("com.vanniktech.maven.publish") {
        tasks.register("shippedDependencies") {
            val list = layout.buildDirectory.file("shipped-dependencies.txt")
            outputs.file(list)
            outputs.upToDateWhen { false }
            doLast {
                val lines = sortedSetOf<String>()
                for (configuration in project.configurations) {
                    if (!classpath.matches(configuration.name) || !configuration.isCanBeResolved) continue
                    val withOpenSsl = configuration.incoming.artifactView {
                        componentFilter { it is ModuleComponentIdentifier && "openssl" in it.module }
                    }.artifacts.associate { it.id.componentIdentifier to it.file }
                    for (component in configuration.incoming.resolutionResult.allComponents) {
                        val id = component.id as? ModuleComponentIdentifier ?: continue
                        val file = withOpenSsl[id]?.let { "\t$it" }.orEmpty()
                        lines += "${id.group}:${id.module}:${id.version}$file"
                    }
                }
                list.get().asFile.writeText(lines.joinToString("") { "$it\n" })
            }
        }
    }
}
