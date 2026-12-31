// A Kotlin Multiplatform library that uses kcoap as any other would: from a Maven repository, here the local one that
// `./gradlew publishToMavenLocal` in the repository root fills, with every kcoap version set by kcoap-bom. It is a
// build of its own, not part of kcoap's, so that it sees only what kcoap publishes. README.md says what it checks.

pluginManagement {
    repositories {
        mavenCentral()
        gradlePluginPortal()
    }
}

// mavenLocal() follows -Dmaven.repo.local, which the configuration cache does not see on its own: reading it here
// makes it an input, so a run against another local repository resolves kcoap again instead of reusing the result
// of the last one.
val localMavenRepository: String? = providers.systemProperty("maven.repo.local").orNull

// -Pkcoap.repository=<url> takes kcoap from there instead: the release workflow builds this sample from GitHub Packages
// once a release is on it. The Gradle properties kcoapUsername and kcoapPassword hold what it asks for.
val kcoapRepository: String? = providers.gradleProperty("kcoap.repository").orNull

dependencyResolutionManagement {
    // Not FAIL_ON_PROJECT_REPOS, as in the other samples: the Kotlin plugin adds repositories for Node.js, Yarn and
    // Binaryen to the project, for js and wasmJs. Gradle ignores them and takes those below.
    repositoriesMode = RepositoriesMode.PREFER_SETTINGS
    repositories {
        // kcoap, as publishToMavenLocal left it, and from nowhere else: a kcoap module the commit did not publish
        // fails resolution instead of coming from Maven Central. Nothing else comes from the local repository.
        exclusiveContent {
            forRepository {
                if (kcoapRepository == null) {
                    mavenLocal()
                } else {
                    maven(kcoapRepository) {
                        name = "kcoap"
                        credentials(PasswordCredentials::class)
                    }
                }
            }
            filter { includeGroup("dev.kcoap") }
        }
        mavenCentral()
        // Node.js and Yarn for the js and wasmJs tests: the repositories kcoap's own build declares, so both builds
        // share Gradle's cached copies.
        ivy("https://nodejs.org/dist") {
            name = "Node.js distributions"
            patternLayout { artifact("v[revision]/[artifact](-v[revision]-[classifier]).[ext]") }
            metadataSources { artifact() }
            content { includeModule("org.nodejs", "node") }
        }
        ivy("https://github.com/yarnpkg/yarn/releases/download") {
            name = "Yarn distributions"
            patternLayout { artifact("v[revision]/[artifact](-v[revision]).[ext]") }
            metadataSources { artifact() }
            content { includeModule("com.yarnpkg", "yarn") }
        }
    }
    versionCatalogs {
        // kcoap's own catalog, for the Kotlin version kcoap is built with, plus the Kotlin Multiplatform plugin,
        // which only the samples apply directly.
        create("libs") {
            from(files("../../gradle/libs.versions.toml"))
            plugin("kotlin-multiplatform", "org.jetbrains.kotlin.multiplatform").versionRef("kotlin")
        }
    }
}

rootProject.name = "kmp-consumer"
