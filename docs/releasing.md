# Releasing

A release is a tag. Pushing `v0.2.0` runs `.github/workflows/release.yml`, and so does the tag of a release candidate such
as `v0.2.0-rc1`, which goes the same way but for Maven Central:

1. **Tag check and release notes** (`notes`): `scripts/check-release-tag` checks that the tag exists on GitHub, looks
   like a version and points at the commit of this run, and the job takes the version's summary from
   [CHANGELOG.md](../CHANGELOG.md) ([below](#release-notes)). If either is missing, the run stops here.
2. **Test** (`test`): the whole CI workflow (unit tests on every target, coverage floors, interop with libcoap and
   libedhoc, the Apple targets, the API reference). Nothing is published if any of it fails, or if a cross-test
   did not run ([testing](testing.md#4-live-interop-with-libcoap-and-libedhoc)).
3. **Publish**, in two jobs on macOS runners, because only macOS can build the iOS and macOS artifacts; the same host
   builds the JVM, Linux, JS and Wasm ones. The version is the tag without its `v`.
   - **Maven Central** (`publish-central`) first, when its secrets are configured. A version with a `-` (`0.2.0-rc1`) is
     left out: Maven Central's limits have room for [one release in a month](#maven-centrals-limits), and what is there
     stays for ever. `publishToMavenCentral` uploads a deployment, and `KcoapPublishing.kt` leaves automatic release off.
     `scripts/check-central-upload` waits until the Portal has checked it; when it is refused, the run stops here and
     nothing is public. Publish it by hand once the whole run is green: in the [Central
     Portal](https://central.sonatype.com), open *Deployments*, check that the `dev.kcoap` deployment is validated and
     lists every module and `kcoap-bom`, then press *Publish*. That cannot be undone. The artifacts reach Maven Central
     about 30 minutes later.
   - **GitHub Packages** (`publish-github-packages`) after it, with the workflow's own token. There every artifact is
     public as soon as it is uploaded, so this comes last.
   - **Build provenance** (`attest`) for the files of the Central deployment ([below](#build-provenance)).
4. **Install** (`install`): [samples/kmp-consumer](../samples/kmp-consumer/README.md) is built from GitHub Packages, as an
   application would be. It compiles for every target and runs its tests on the JVM, Linux, js and wasmJs. When it fails,
   the release is not announced.
5. **GitHub Release** (`release`) whose body is that summary, followed by the notes GitHub generates from the merged
   pull requests. A version with a `-` is marked as a pre-release. The release is created before the Central deployment
   is published, so the Maven Central coordinates its body gives resolve only after that step.
6. **API reference** (`docs-build` runs Dokka, `docs` deploys) on GitHub Pages, through the `github-pages` environment,
   which must allow `v*` tags ([after the release](#after-the-release)).

```bash
git tag v0.2.0
git push origin v0.2.0
```

### Before you tag

1. CI is green on `main`, and so are the last runs of *Nightly* and *Known vulnerabilities*.
2. In CHANGELOG.md, `## Unreleased` is renamed to `## <version> - <date>`, with the day of the tag, and a new
   `## Unreleased` stands above it. The entry opens with a summary ([release notes](#release-notes)). Compare it with
   what the API really changed: `git diff v<last version> -- '*/api/*'`. Every removed or changed line there is in the
   entry, with a migration note ([versioning](versioning.md#how-the-build-enforces-it)).
3. The documents name the new version as the latest: the install instructions, "The latest release is" in SECURITY.md
   and in [getting started](getting-started.md), and the placeholders in the issue templates. This lists the
   candidates; what tells of the past stays:

   ```bash
   git grep -n -F '<last version>' -- '*.md' .github samples ':!CHANGELOG.md' ':!web'
   ```

   `scripts/check-status` compares SECURITY.md, README.md, getting started, platforms and the READMEs of kcoap-bom,
   kcoap-crypto-bc, -pq and -keystore with the changelog, and nothing else. Sentences about what the new version
   will bring go, such as "until it is out". The website waits until [after the release](#after-the-release).
4. If `release.yml` or `build-logic` changed since the last release, there was a [release
   candidate](#a-release-candidate).
5. All of that is merged into `main` by a pull request, and the release's tag goes on that merge.
6. **For 0.2.0:** read what [Adoptium](https://adoptium.net/news/) says about the security incident for which it took
   `api.adoptium.net` offline in December 2026, and whether builds of Temurin 21 are affected. The release is built with
   one ([the JDK](#the-jdk)); the page of its run names which. Until that is answered, do not press *Publish* in the
   Central Portal. On 2026-12-31 the API answered again, and neither the news nor Adoptium's status page had a word about
   the incident. GitHub's macOS image had Temurin 21.0.13.1 of November and was itself made on 2026-12-15, ten days
   before the API went offline.

What comes later is under [After the release](#after-the-release).

### A release candidate

A candidate such as 0.2.0-rc1 is a complete release for trying in real applications, and rehearses the workflow. Every
point above holds for it, with these differences:

- **Its artifacts are on GitHub Packages only**, so the install instructions in the README and in [getting
  started](getting-started.md#add-kcoap-to-a-build) have that repository, and say how to get the token it asks for. The
  final release brings `mavenCentral()` alone back. `scripts/check-status` fails when they do not fit the version.
- **The first candidate's entry in CHANGELOG.md has everything new since the last final release**, and the entry of each
  later one what changed since the candidate before it. The final release joins them under its own heading, and says
  first what changed since the last candidate.
- **GitHub does not call it the latest release**, and shows the last final one as that. Where people should rather take
  the candidate, as with those of 0.2.0 because nobody should use 0.1.0, change it by hand after the run:

  ```bash
  gh release edit v0.2.0-rc2 --prerelease=false --latest
  ```
- **`kcoap.version` stays**, `0.2.0-SNAPSHOT` here.

What a candidate cannot rehearse is the way to Maven Central: `scripts/check-central-upload`, the checksums and `attest`.
The final release is the first to show them, and until *Publish* is pressed, its deployment can be dropped.

Each job has a token with only the permissions it needs: the tests can read the repository and nothing else,
`publish-github-packages` can write packages, `attest` can sign provenance, `release` can write the GitHub Release, and
`docs` can deploy Pages. A job that may sign or deploy runs no code of the build. The two jobs that publish compile
everything themselves and restore no Gradle cache. [Supply chain](#supply-chain) has the rest.

### When a release fails half way

Use **Re-run failed jobs** on the run's page. It keeps the jobs that passed and goes on from the one that failed:

| Failed job | What is out there | What the new attempt does |
|---|---|---|
| `notes`, `test` | nothing | runs again. A test that is wrong needs a new commit, and so the tag moved to it: delete the tag and push it again (an administrator, [below](#release-notes)) |
| `publish-central` | perhaps a deployment in the Central Portal, which nobody can use yet. When Maven Central refused it, the job's log has the reasons, and a new attempt needs them fixed: a new commit, and the tag moved to it, as above | uploads a new deployment. **Drop the old one** in the Portal (*Deployments* → *Drop*), so that only one can be published |
| `publish-github-packages` | some of the artifacts | uploads the ones that are missing and skips the ones that are complete (`GitHubPackages.kt`): GitHub Packages takes a file of a released version once, and answers a second upload with an error |
| `install` | everything | runs again. If an artifact is wrong, not GitHub: delete the version of every package there, fix it, and move the tag as above |
| `attest`, `release`, `docs-build`, `docs` | everything | runs again; none publishes artifacts |

An upload that breaks off in the middle of one artifact leaves it with only a part of its files, for example a jar
without its POM. Gradle uploads all files of an artifact or none, and GitHub Packages refuses those it already has, so
the next attempt fails and names the artifact: delete that version of that package on GitHub, as an administrator, and
re-run the job.

*Re-run all jobs* works too, but uploads a second Central deployment: publish one and drop the other. Once a version is
published in the Central Portal it is final; what is wrong with it is fixed in the next version.

The workflow in this form (since 0.2.0) ran for the first time with 0.2.0-rc1, and passed (run 52994351113). *Re-run all
jobs* has not been tried with it yet: do it once, and check that `publish-github-packages` skips every artifact (`SKIPPED`
in its log) and that `docs` deploys again.

GitHub re-runs a run for 30 days. After that, or when a tag's run never started, start the workflow by hand (Actions →
Release → *Run workflow*): choose the tag, not a branch, under *Use workflow from*, and give the version without the
`v`. A run by hand never creates the tag. The ruleset on `v*` tags lets only administrators do that, so the workflow's
token could not, and the `notes` job fails for a version without a tag before anything is tested or published.

## Release notes

The body of the GitHub Release comes from CHANGELOG.md, so the version's entry must be in the commit that is
tagged, written before the tag is pushed: the `notes` job reads CHANGELOG.md at that commit. How it finds the
summary:

- The version is the tag without its `v`: `v0.1.0` gives `0.1.0`. A run by hand turns its version input into
  the tag `v<version>` first, so both ways find the same entry. An input with a leading `v` (`v0.1.0`) fails
  the job before anything else, since it would become the tag `vv0.1.0`.
- The entry's heading is `## <version>`, alone or followed by a space, as in `## 0.1.0 - 2026-11-06`. The match
  is exact, so `0.1.0` never finds `## 0.1.0-rc1 - …`, and `## Unreleased` is never used: rename it to the
  version and its date, and start a new `## Unreleased` above it. A pre-release needs a heading of its own:
  `v0.2.0-rc1` reads `## 0.2.0-rc1 - <date>`, never `## 0.2.0` or `## Unreleased`, and the final release then
  needs its own `## 0.2.0 - <date>` entry.
- The summary is every line after that heading up to the entry's first `### ` heading (`### Added` and the
  others), or up to the next `## ` heading when the entry has no subsections, without the blank lines around
  it. Each paragraph and list item is joined into one line, since GitHub shows a newline inside a release
  body's paragraph as a line break; code blocks stay as they are. Links relative to the repository root, such
  as `docs/checklist.md`, are pointed at the tag, since the release page would resolve them against itself. A
  last line links to the whole entry, CHANGELOG.md at the tag.
- The job passes the result to the GitHub Release step as a file (`body_path`, through the `release-notes`
  artifact), and `generate_release_notes` stays on, so GitHub's list of merged pull requests follows it. The run's
  summary page shows the body as soon as the `notes` job ends, before anything is published.
- No section for the version: the job fails with an error that names the version, so the artifacts are not
  published and no GitHub Release is created. Delete a tag pushed without the
  entry (`git push --delete origin v<version>`), add the entry, and tag the commit that has it. A ruleset
  protects `v*` tags, so delete the tag as an administrator, a bypass actor of that ruleset. An entry with no
  summary above its first `### ` heading only warns: its body is the link alone.

## Release freeze

No `v*` tag was pushed until the API-breaking work packages of the refactoring plan had merged
([target-architecture.md](target-architecture.md), section 4): A1–A5, W1, B1–B3, C1, D1, D2 and C3. T1,
I1, P1, C2 and B4 did not block the release. A ruleset protects `v*` tags (Settings → Rules → Rulesets): only
administrators can push one, so an accidental tag cannot publish.

The freeze list was complete on 2026-11-06: C3, its last package, merged after A1–A5, W1, B1–B3, C1, D1 and
D2. Pull request #1 brought it to `main` the same day, and 0.1.0 was tagged on that merge, `3ccf4e4`.

### The 0.1.0 checklist

What had to be true before 0.1.0 was tagged, kept as the record of the first release. What a later release repeats is
under [Before you tag](#before-you-tag).

- **done:** the freeze list above merged, and pull request #1 brought it to `main` on 2026-11-06; the release
  workflow ran the whole CI workflow again on the tagged commit, and it passed;
- **done (WP-P1):** nothing deprecated before the release is left in the API, so 0.1.0 ships no API that is
  already on its way out ([versioning](versioning.md#deprecation-from-10)): the constructors of `CoapEndpointConfig`
  and `CoapClientConfig`, deprecated by WP-D1 for their builders, are gone, and no other `@Deprecated` declaration
  is left in the published modules;
- **done:** [CHANGELOG.md](../CHANGELOG.md) has an entry for the version, with migration notes, headed
  `## <version> - <date>` and opening with the summary that became the release body
  ([release notes](#release-notes)), for 0.1.0 dated 2026-11-06, the day of the tag;
- **done:** the Maven Central and signing secrets are set ([below](#before-the-first-maven-central-release)), on
  2026-11-06; the license is set, and the `dev.kcoap` namespace is verified;
- **done, in CI (WP-P1):** `./gradlew publishToMavenLocal` works and the sample consumers build against it through
  `kcoap-bom` ([getting started](getting-started.md#add-kcoap-to-a-build)): the CI `jvm-consumer` job builds and runs
  [samples/jvm-consumer](../samples/jvm-consumer/README.md), whose `verifyKcoapFromBom` fails when a kcoap module on
  its classpath has a version the BOM does not set, and the same program from the POMs alone, as Maven reads them
  (`pom-only`), and the `js-consumer` job builds
  [samples/js-consumer](../samples/js-consumer/README.md) within its bundle-size budget and runs it in headless
  Chrome. `verifyBomConstraints` (the unit job) keeps the BOM equal to the published modules. The modules' own
  POMs name the license, the developer and the SCM, as `PublishingPluginTest` checks the convention plugin does in
  a fixture build: **done (WP-P1)** for all 127 POMs of a `publishToMavenLocal` at its commit, and checked again on
  the release commit, where this prints nothing:

  ```bash
  for p in ~/.m2/repository/dev/kcoap/*/<version>/*.pom; do
      grep -q '<license>' "$p" && grep -q '<developer>' "$p" && grep -q '<scm>' "$p" || echo "$p"
  done
  ```

- **done:** the ABI dumps are current (`checkKotlinAbi` passed on both CI runners in the release's test step);
  0.1.0 is the first release, so there was no earlier dump to compare with the CHANGELOG entry
  ([versioning](versioning.md));
- **done:** the install instructions (README, getting-started.md, versioning.md, the module READMEs) name 0.1.0
  from Maven Central, not a snapshot from Maven Local, since the release commit. The website followed once the
  artifacts were on Maven Central ([after the release](#after-the-release));
- **done:** GitHub Pages is enabled with "GitHub Actions" as its source (Settings → Pages), checked on
  2026-11-06. That was not enough: the `github-pages` environment allowed deployments from `main` only, so the
  API reference job of the release failed until it also allowed `v*` tags ([after the release](#after-the-release)).

## After the release

- Publish the deployment in the Central Portal (step 3 above; a release candidate has none), and check that
  `dev.kcoap:kcoap-bom:<version>` resolves from Maven Central. **Done for 0.1.0:** the release workflow
  (run 42298365400) uploaded deployment `743641f4-0507-4572-855f-4e769e22fd10`, the owner published it on
  2026-11-06, and 0.1.0 is on Maven Central.
- Check one file from there as a user would ([build provenance](#build-provenance)).
- After a final release, set `kcoap.version` in `gradle.properties` to the next version with `-SNAPSHOT`, as
  [versioning](versioning.md#version-numbers) asks between releases. **Done for 0.1.0:** 0.2.0-SNAPSHOT.
- Bring the website to the release once its artifacts can be installed:
  [web/README.md](../web/README.md#with-each-release) lists the places. **Done for 0.1.0** on 2026-11-07.
- Add the release to the milestones in the [roadmap](roadmap.md).
- Check that the API reference is online at https://adihack.github.io/kcoap/. **Done for 0.1.0:** the `docs`
  job of run 42298365400 failed at first, because the `github-pages` environment allowed deployments from `main`
  only, and a release runs on its `v*` tag. The owner added a rule for tags matching `v*` beside `main`
  (Settings → Environments → `github-pages` → *Deployment branches and tags*), and the job, run again, deployed
  the reference from `v0.1.0`. Every later release deploys its reference by itself.

## Supply chain

What kcoap builds with is fixed, and how each part is kept current:

| What | Fixed by | Updated by |
|---|---|---|
| Actions in the workflows | commit SHA, with the version beside it | Dependabot, weekly, seven days after their release |
| Libraries and Gradle plugins | exact versions in `gradle/libs.versions.toml`; the build fails for a version range | Dependabot, the same way |
| JDK of the build | the JDK 21 of GitHub's runner image ([below](#the-jdk)); **not pinned** | GitHub, with each new image |
| Gradle | version and SHA-256 of the distribution (`gradle-wrapper.properties`); `setup-gradle` checks the wrapper's jar | Dependabot |
| npm packages of the tests | `kotlin-js-store/yarn.lock` and `kotlin-js-store/wasm/yarn.lock` | by hand, with Kotlin or `npm-ws` (`./gradlew kotlinUpgradeYarnLock`) |
| Base image of the interop peers | digest | Dependabot |
| libcoap, libedhoc | commit | by hand, together with the cross-tests |
| ktlint, actionlint | SHA-256 in `scripts/lint`, digest in `checks.yml` | by hand |
| RFCs, NIST's and Wycheproof's vectors | commits in `tools/`; the generated files are committed and compared every week | by hand |

Known vulnerabilities in what ships are looked for every day ([SECURITY.md](../SECURITY.md)).

**No dependency verification.** Gradle can compare every download with checksums in
`gradle/verification-metadata.xml`. kcoap does not, on purpose. Dependabot does not write that file (looked up in its
source in December 2026), so every one of its pull requests would fail until somebody regenerates the file, and the
Apple targets need a Mac for that. What it would buy is little here: the checksums come from the first download,
so they prove that a file did not change since, and Maven Central does not let anybody change a released file. The
Kotlin/Native compiler, Node.js and Yarn are what a release takes from other servers. This changes when Dependabot
writes the file, or when kcoap takes a library from a repository that allows changes.

**No lock files either.** They would record transitive versions, but those follow from the exact versions in the catalog:
no library kcoap uses asks for a range, and the build fails when one does.

**No SBOM is published.** What a kcoap artifact depends on is in its POM and its Gradle module metadata, with
versions, which is what SBOM tools read for the application that uses it. No third-party code is copied into kcoap's
artifacts ([third-party material](third-party.md)). The one thing no such tool sees is the OpenSSL inside
cryptography-kotlin's Linux klib: an SBOM of a Linux executable with `kcoap-crypto-default` has to name it by hand.

### The JDK

The artifacts are built by the JDK 21 that GitHub's macOS image holds, Eclipse Temurin, on the runner `macos-latest`.
[`.github/actions/image-jdk`](../.github/actions/image-jdk/action.yml) selects it and writes its version and the image's
to the page of the run. `setup-java` is not used there: for a Mac it asks `api.adoptium.net`, and when that was taken
offline on 2026-12-25, during an investigation of a security incident, no macOS job could run.

That makes a release independent of the API on its day, and not of Adoptium: GitHub takes the image's JDK from the same
place when it builds the image. No code of the JDK goes into kcoap's artifacts, but it runs the compiler that writes
them, so a bad one could change them. The version moves with the image, which is why the run's page records it.

### Build provenance

The `attest` job has GitHub sign a statement that this workflow built these files, at which commit and tag. It covers the
jars, archives, POMs and module files of the Maven Central deployment, not the sources and javadoc jars, and not what
is on GitHub Packages, which another job compiles again. Anybody can check a file with the GitHub CLI:

```bash
curl -O https://repo1.maven.org/maven2/dev/kcoap/kcoap-coap-jvm/<version>/kcoap-coap-jvm-<version>.jar
gh attestation verify kcoap-coap-jvm-<version>.jar --repo adihack/kcoap \
    --signer-workflow adihack/kcoap/.github/workflows/release.yml
```

It holds from the first release after 0.1.0. The signature (`.asc`) says that the holder of kcoap's key published the
file; the provenance says what it was made from.

### Repository settings

The workflows cannot set these, so the owner does, under Settings:

| Setting | Why |
|---|---|
| Rules → Rulesets → `main` → required checks: every job of CI, "Sign-off on every commit", "Website", "Style, documents, scripts and workflows" and the "CodeQL" jobs. Not "Known vulnerabilities" or "Test vectors", which can fail for reasons outside a pull request | a required check is known by its job's name: after a job is renamed, pull requests wait for the old name for ever |
| Advanced Security → Dependabot alerts: on | GitHub then warns about vulnerable actions and npm packages, which `check-vulnerabilities` does not look at |
| Advanced Security → private vulnerability reporting: on | SECURITY.md sends people there |
| Advanced Security → code scanning: advanced setup (`codeql.yml`), not the default one | GitHub refuses the results of the workflow while the default setup is on |
| Actions → General: read-only workflow token, and "Require actions to be pinned to a full-length commit SHA" | a new workflow without `permissions` can then do no harm, and a tag cannot slip in |
| Pages → source "GitHub Actions"; environment `github-pages` allows `main` and `v*` tags | the `docs` job deploys from a tag |

## What is published

Every module whose build applies a tier plugin (`kcoap.kmp-library`, `kcoap.kmp-jvm-native-library`,
`kcoap.kmp-jvm-library`), except the modules that apply `kcoap.unpublished` first. Today that is
kcoap-dtls, whose SPIs have no engine yet; it joins the published set, with its ABI dumps, when the
engine lands (roadmap E1). kcoap-swift-smoke, the Swift smoke test of the macOS CI job, and kcoap-load, the load
generator, are never published: they apply `kcoap.unpublished` and the Kotlin plugin, not a tier plugin. An
unpublished module is still built and tested, but has no Maven publication, no API reference page and no ABI dumps.

And `kcoap-bom`, the bill of materials, which applies `kcoap.bom`: a Java platform, published with the same
coordinates scheme and POM, whose constraints are the multiplatform and JVM artifacts of every published module,
generated from the modules that apply `kcoap.publishing` and checked by `verifyBomConstraints`
([ADR 0016](adr/0016-bom-from-published-modules.md)). It has no code, so no ABI dumps and no API reference page.

A module has two publications ([ADR 0024](adr/0024-kotlin-archives.md)): the module itself, whose `.kar.xz` archive
holds what every target but the JVM needs, and `<module>-jvm` with the jar for the JVM and Android.

### Maven Central's limits

A publisher may put 1,167 files, 78 MB and 7 releases on Maven Central in a calendar month. That was in December 2026,
on [Sonatype's page](https://central.sonatype.org/publish/maven-central-publishing-limits/); the numbers can change,
and the *Usage Center* in the Central Portal (under *Publishing*) has the current ones and what is used. A release of
kcoap has about 800 files, so **one fits into a month and two do not**. This counts them, each with its signature and
two checksums:

```bash
./gradlew publishToMavenLocal -Dmaven.repo.local=<an empty directory>
echo $(( 4 * $(find <that directory>/dev/kcoap -type f ! -name 'maven-metadata*' | wc -l) ))
```

Going over a limit starts a grace period of 30 days. When it has ended, Maven Central refuses releases that go over
the limit, and there is a new grace period only after two months in a row within the limits. 0.1.0 used one up with
its 2,788 files in November 2026. So before a second release in a month, for example after a security report, look at
the Usage Center. If the release does not fit, write to central-support@sonatype.com before publishing: open source
projects can ask for a higher limit. [Release candidates](#a-release-candidate) stay off Maven Central for this reason.

## ABI dumps

Every published module commits dumps of its public API in `<module>/api`: `<module>.api` for the JVM
class files and `<module>.klib.api` for the klibs of every other target (Apple, Linux, js, wasmJs). They
come from the Kotlin Gradle plugin's ABI validation, configured once in `build-logic` (`KcoapBuild.kt`):

```bash
./gradlew checkKotlinAbi    # fails when the public API differs from the dumps (part of check and scripts/test unit)
./gradlew updateKotlinAbi   # rewrites the dumps; commit the diff together with the API change
```

Declarations marked `@InternalKcoapApi` are left out. Every API change therefore shows up as a dump diff
in review, and a work package lists the changes its diff must match.

**Apple targets.** Linux builds the Apple klibs too (Kotlin's klib cross-compilation), so the dumps
written on Linux include `iosArm64`, `iosSimulatorArm64` and `macosArm64`, and the macOS CI job checks
them again with the native toolchain. Should a host ever be unable to build an Apple target (for example
after an Apple source set gains cinterop), `updateKotlinAbi` keeps that target's entries from the
committed dump instead of dropping them (`keepLocallyUnsupportedTargets`), and they must be refreshed on
macOS:

```bash
./gradlew updateKotlinAbi   # on a Mac with Xcode; commit the changed */api/*.klib.api files
```

## Secrets

Set under Settings → Secrets and variables → Actions. All are optional: without them the release still
goes to GitHub Packages, unsigned.

| Secret | Used for |
|---|---|
| `MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_PASSWORD` | the user token from central.sonatype.com (Account → Generate User Token) |
| `SIGNING_KEY` | an ASCII-armoured GPG private key (`gpg --export-secret-keys --armor <id>`); Maven Central requires signed artifacts |
| `SIGNING_KEY_ID` | the last 8 characters of the key id |
| `SIGNING_PASSWORD` | the key's passphrase |

GitHub Pages must be enabled once, with "GitHub Actions" as the source (Settings → Pages); the
workflow's own token cannot turn it on. Its `github-pages` environment must allow `v*` tags, or the API
reference job fails ([after the release](#after-the-release)).

## Before the first Maven Central release

- **License: done.** kcoap is licensed under the Apache License 2.0. [LICENSE](../LICENSE) and
  [NOTICE](../NOTICE) are in the repository root; `gradle.properties` sets `kcoap.license.name=Apache-2.0`
  and `kcoap.license.url=https://www.apache.org/licenses/LICENSE-2.0.txt`; and `kcoap.publishing` writes
  the license into every POM with distribution `repo`, together with the website (`https://kcoap.dev`),
  the maintainer, GitHub Issues and the SCM URLs (`build-logic/src/main/kotlin/KcoapProject.kt`). A
  module without the two properties fails to configure instead of publishing a POM that Maven Central
  rejects.
- **Namespace: done.** The group is `dev.kcoap` (`kcoap.group` in `gradle.properties`), backed by the
  `kcoap.dev` domain, whose DNS is on Cloudflare. The Central Portal verified it on 2026-11-06 through a
  DNS `TXT` record on `kcoap.dev`. The steps below stay as the record of how, and for a namespace that
  ever needs verifying again.
- **User token: done.** Generated in the [Central Portal](https://central.sonatype.com) under *Account* →
  *Generate User Token*; its username and password are the `MAVEN_CENTRAL_USERNAME` and
  `MAVEN_CENTRAL_PASSWORD` repository secrets ([Secrets](#secrets)), set on 2026-11-06.
- **Signing key: done.** The `SIGNING_KEY`, `SIGNING_KEY_ID` and `SIGNING_PASSWORD` secrets hold the release
  key below, set on 2026-11-06. 0.1.0 was signed with it (its `.asc` files on Maven Central name the key ID
  `4A7E491069FAEAB3`), so the three secrets work. If they change, a wrong passphrase fails the upload,
  and nothing is published.

### The release signing key

Every artifact, on Maven Central and on GitHub Packages, carries a detached signature (`.asc`) made with this
key:

| | |
|---|---|
| Fingerprint | `5833 7699 D9CB 8E6F 5EB1  BDFB 4A7E 4910 69FA EAB3` |
| User ID | Adrian Sołtys (kcoap release signing) &lt;adrian.soltys@seelso.net&gt; |
| Algorithm | RSA 4096, one primary key that certifies and signs, with no subkeys |
| Created, expires | 2026-11-06, 2029-11-05 |
| Published on | `keyserver.ubuntu.com`, one of the three key servers Maven Central checks |

To check a downloaded artifact: `gpg --keyserver keyserver.ubuntu.com --recv-keys 58337699D9CB8E6F5EB1BDFB4A7E491069FAEAB3`,
then `gpg --verify <artifact>.asc <artifact>`.

The key has no subkeys because Maven Central verifies signatures against the primary key only
([its GPG requirements](https://central.sonatype.org/publish/requirements/gpg/)). It was made with
`gpg --quick-generate-key "<user id>" rsa4096 sign 3y`, which creates the primary key alone, and its secret
part went into the secret through a pipe (`gpg --export-secret-keys --armor <fingerprint> | gh secret set
SIGNING_KEY`), so it was never written to the repository. The owner keeps an offline copy and the revocation
certificate.

**Before it expires**, extend it (`gpg --edit-key <fingerprint>`, then `expire` and `save`), send the public
key to the key server again (`gpg --keyserver keyserver.ubuntu.com --send-keys <fingerprint>`) and set
`SIGNING_KEY` again from the extended key. A new key instead needs all three secrets, the key server, and
this table and the website's releases page updated, and the CHANGELOG of the first release it signs says so.

### Verifying the dev.kcoap namespace

1. **Central Portal.** Sign in at [central.sonatype.com](https://central.sonatype.com), go to
   *Namespaces*, choose *Add Namespace* and enter `dev.kcoap`. The new namespace's card shows its
   **Verification Key**; copy it from the card's menu (*View ID*) or with the clipboard icon. Do not press
   *Verify Namespace* yet.
2. **Cloudflare.** In the dashboard, choose `kcoap.dev` → *DNS* → *Records* → *Add record*, fill in the
   record and save it:

   | Field | Value |
   |---|---|
   | Type | `TXT` |
   | Name | `@` (Cloudflare then shows `kcoap.dev`) |
   | Content | the Verification Key, exactly as copied, without quotes |
   | TTL | Auto |

   The Portal looks the key up on the exact domain `kcoap.dev`, so the record goes on the domain itself,
   not on a subdomain such as `dev.kcoap.dev` or `_sonatype.kcoap.dev`. Other `TXT` records on
   `kcoap.dev` do not get in the way.
3. **Check that it resolves** from a public resolver:

   ```bash
   dig +short TXT kcoap.dev @1.1.1.1    # prints the key in quotes
   ```

   Without `dig`: `nslookup -type=TXT kcoap.dev 1.1.1.1`.
4. **Only then press *Verify Namespace*** on the namespace's card, and wait until it shows as verified.
   If the Portal looks before the record resolves, its resolver may cache the empty answer for the
   zone's negative-caching time (30 minutes with Cloudflare's default SOA, which kcoap.dev has), which
   delays verification by that long.
5. **Keep the record** after the namespace is verified. Removing it gains nothing, and it shows how the
   namespace was verified.

## Trying a release locally

```bash
./gradlew publishToMavenLocal -Pkcoap.version=0.2.0-local   # into ~/.m2/repository/dev/kcoap, unsigned
./gradlew dokkaGenerate                                     # API reference in build/dokka/html
```

The artifacts land under `kcoap.group` (`dev/kcoap/<module>/<version>`), one per published module and
target, and `kcoap-bom`; kcoap-dtls is not among them.

Consumers of GitHub Packages need a GitHub token with `read:packages`; [getting
started](getting-started.md#add-kcoap-to-a-build) has the build.
