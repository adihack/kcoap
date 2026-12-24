import org.gradle.api.GradleException
import org.gradle.api.Project
import org.gradle.api.publish.maven.MavenPublication
import org.gradle.api.publish.maven.tasks.PublishToMavenRepository
import org.gradle.kotlin.dsl.withType
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import java.util.Base64

private const val NOT_FOUND = 404

/** Answers that mean "there": GitHub redirects to where a file is stored. */
private val FOUND = 200..399

/** The name of the GitHub Packages repository, which Gradle puts into its tasks and credential properties. */
internal const val GITHUB_PACKAGES: String = "GitHubPackages"

/** Where GitHub Packages keeps the artifacts of [repository]; `kcoap.packages.url` replaces it in tests. */
internal fun Project.gitHubPackagesUrl(repository: String): URI =
    URI(providers.gradleProperty("kcoap.packages.url").getOrElse("https://maven.pkg.github.com/$repository").removeSuffix("/") + "/")

/**
 * Lets a release that broke off be run again. GitHub Packages refuses a file it already has (409), so without this
 * the second run fails at the first artifact of the first one. Each publication asks for its files first:
 *
 * - all there: the task is skipped;
 * - none there: it publishes;
 * - some there: it fails and names the version to delete, since the missing files cannot be added by publishing the
 *   whole again, and a release must not count that publication as done. That takes a clear 404 for each file it lacks:
 *   an outage in between is no reason to delete anything, only to run again.
 *
 * When it says "there" of no file, whatever else it says, the upload finds out why.
 */
internal fun Project.skipWhatGitHubPackagesHas(packages: URI) {
    val username = providers.gradleProperty("${GITHUB_PACKAGES}Username")
    val password = providers.gradleProperty("${GITHUB_PACKAGES}Password")
    // A signed release has a signature next to every file.
    val isSigned = isSigningConfigured()
    tasks.withType<PublishToMavenRepository>().configureEach {
        if (!name.endsWith("To${GITHUB_PACKAGES}Repository")) return@configureEach
        // Read once the publication has its artifacts; the configuration cache keeps the names.
        val published = provider { PublishedFiles.of(publication, isSigned) }
        onlyIf("GitHub Packages does not have it yet") {
            val files = published.get()
            val answers = files.lookUp(packages, "${username.orNull.orEmpty()}:${password.orNull.orEmpty()}")
            val missing = answers.filterValues { it !in FOUND }
            if (missing.isNotEmpty() && missing.size < answers.size) {
                missing.entries.firstOrNull { it.value != NOT_FOUND }?.let { (name, status) ->
                    throw GradleException("GitHub Packages did not say whether it has $name ($status). Run this again.")
                }
                throw GradleException(
                    "GitHub Packages has only a part of ${files.coordinates}: it lacks ${missing.keys.joinToString()}. It refuses " +
                        "files it already has, so delete that version of the package there and run this again (docs/releasing.md).",
                )
            }
            missing.isNotEmpty()
        }
    }
}

/** The files of one publication: [names] in the directory [path] of a Maven repository. */
private class PublishedFiles(val coordinates: String, private val path: String, private val names: List<String>) : java.io.Serializable {
    /** The HTTP status [repository] answers with for each of the [names]. */
    fun lookUp(repository: URI, credentials: String): Map<String, Int> {
        val authorization = "Basic " + Base64.getEncoder().encodeToString(credentials.toByteArray())
        // Redirects are not followed: one to the file's storage says enough, and must not get the credentials.
        val client = HttpClient.newBuilder().connectTimeout(TIMEOUT).build()
        val answers = names.map { name ->
            val request = HttpRequest.newBuilder(repository.resolve("$path/$name"))
                .header("Authorization", authorization).timeout(TIMEOUT).build()
            client.sendAsync(request, HttpResponse.BodyHandlers.discarding())
        }
        return names.zip(answers).associate { (name, answer) -> name to answer.join().statusCode() }
    }

    companion object {
        private val TIMEOUT: Duration = Duration.ofSeconds(60)

        fun of(publication: MavenPublication, isSigned: Boolean): PublishedFiles {
            val group = publication.groupId
            val artifact = publication.artifactId
            val version = publication.version
            val suffixes = publication.artifacts.map { file ->
                file.classifier?.takeIf { it.isNotEmpty() }?.let { "-$it" }.orEmpty() + "." + file.extension
            }
            val files = (suffixes + ".pom" + ".module").distinct().map { "$artifact-$version$it" }
            return PublishedFiles(
                "$group:$artifact:$version",
                "${group.replace('.', '/')}/$artifact/$version",
                if (isSigned) files + files.map { "$it.asc" } else files,
            )
        }
    }
}
