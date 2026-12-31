# 0024. One archive per module for every target but the JVM

Date: 2026-12-31. Status: accepted.

## Context

Kotlin Multiplatform publishes a module for each target: besides the module itself a jar for the JVM and a klib each
for iOS, the iOS simulator, macOS, Linux, js and wasmJs, every one with a POM, module metadata, sources, a javadoc
jar, signatures and checksums. For kcoap's seventeen modules and the BOM those are 127 publications, and 0.1.0 put
2,788 files on Maven Central.

Since the end of 2026 Maven Central [limits](https://central.sonatype.org/publish/maven-central-publishing-limits/)
what a namespace may publish in a calendar month without paying: 1,167 files, 78 MB and 7 releases. One release of
kcoap in that form is more than twice what a month allows.

Kotlin 2.5 can publish a module's klibs as one archive instead (`kotlin.publicationFormat=KOTLIN_ARCHIVE`): a
`.kar.xz` file that belongs to the module itself and holds what every target but the JVM needs. The jar for the JVM
and Android stays a publication of its own. Kotlin calls publishing this way experimental, and using such a library
not.

## Decision

- **kcoap publishes Kotlin archives**, from 0.2.0 on: 35 publications and about 760 files a release.
- **kcoap builds with Kotlin 2.5**, which the archives need.
- **A separate project proves that they work.** [samples/kmp-consumer](../../samples/kmp-consumer/README.md) takes
  kcoap from a Maven repository, compiles for each of its targets and runs CoAP, OSCORE and EDHOC on those that the
  machine can run. CI does it on Linux and on macOS, where releases are built.

What else was considered: fewer targets or modules, which takes something away from users to please a counter; asking
Sonatype for a higher limit, which open source projects can do, and which stays open for a month that needs a second
release; and a release every few months within their grace periods, which would rule out a quick one after a security
report.

## Consequences

- **Projects for targets other than the JVM and Android need Kotlin 2.5.** Kotlin 2.4.21 stops with "Unsupported
  Kotlin Archive (.kar) used" and says to upgrade. Without the archives they would need Kotlin 2.4, like the JVM and
  Android.
- A `dev.kcoap:<module>-linuxx64` or `-iosarm64` no longer exists. Gradle builds name the module and find what they
  need in its metadata, so only a build that named the artifact of one target notices.
- One release fits into a month, a second does not ([releasing](../releasing.md#maven-centrals-limits)).
- The format may change while it is experimental. A version on Maven Central cannot be changed, so should a later
  Kotlin stop reading these archives, users of that Kotlin need a new release of kcoap.
- **Going back** is one line in `gradle.properties` and a release: nothing in the code depends on the format.
