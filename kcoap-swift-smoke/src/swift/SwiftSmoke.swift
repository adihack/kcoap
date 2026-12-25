// The Swift smoke test of WP-D2 (docs/target-architecture.md): kcoap from Swift, through the KcoapSmoke framework
// that kcoap-swift-smoke links for macOS. Run by `./gradlew :kcoap-swift-smoke:swiftSmoke` (scripts/test swift) in
// the macOS CI job. It checks that
//
//   1. a CoapClientConfig is built from Swift with explicit values, through CoapClientConfig.Builder (WP-D1), since
//      Swift does not see Kotlin's default arguments;
//   2. a request nobody answers fails with an NSError that Swift catches, whose userInfo holds the Kotlin
//      CoapException (a KcoapException) with reason RESPONSE_TIMEOUT, instead of ending the process;
//   3. CoapUri.parse throws an NSError for a malformed URI, with the Kotlin IllegalArgumentException in its userInfo;
//   4. a call to a host name that the client has no resolver for fails with an NSError, a CoapException with reason
//      UNRESOLVED_HOST, and one whose URI is a malformed string as CoapUri.parse does;
//   5. KtorUdpTransport.bind throws an NSError for a port that is taken, a kotlinx.io.IOException, and for text that is
//      no host, a CoapException with reason UNRESOLVED_HOST;
//   6. SecurityContext.derive throws an NSError when the application's SequenceNumberStore, here one written in Swift,
//      throws an error of its own: an OscoreException with CONTEXT_NOT_DERIVED that has the store's error as cause.
//
// Every check prints one line; the process exits with 1 when any of them failed, and 0 otherwise. A watchdog ends
// it with 1 after 60 s, so a completion handler that never reaches Swift fails the CI step with a message rather than
// hanging the runner.

import Foundation
import KcoapSmoke

/// The key under which Kotlin/Native puts the Kotlin exception in the userInfo of the NSError it throws.
let kotlinExceptionKey = "KotlinException"

/// The target of the request in check 2: nothing is attached there on the client's in-memory network.
let unansweredUri = "coap://127.0.0.1:5683/smoke"

/// The URI of checks 3 and 4: its IPv6 literal has no closing bracket.
let malformedUri = "coap://[::1/broken"

/// The host name of check 4, which the client's default resolver does not look up.
let namedUri = "coap://sensor.example"

/// The host of check 5: too few parts for an IPv4 address, and no host name, so nothing is looked up either.
let noHost = "127.1"

/// How long the whole script may take; check 2 waits for a 300 ms timeout, everything else is immediate.
let watchdogSeconds = 60.0

/// The store of check 6 as an app writes one, on a device without space: it knows no context and cannot record one.
final class FullStore: SequenceNumberStore {
    func load(contextName: String) async throws -> KotlinLong? { nil }

    func store(contextName: String, limit: Int64) async throws {
        throw CocoaError(.fileWriteOutOfSpace)
    }
}

@main
struct SmokeMain {
    static func main() async {
        DispatchQueue.global().asyncAfter(deadline: .now() + watchdogSeconds) {
            print("FAIL  the smoke test did not finish within \(Int(watchdogSeconds)) s")
            exit(1)
        }
        var failures = 0
        func check(_ condition: Bool, _ what: String) {
            if condition {
                print("ok    \(what)")
            } else {
                failures += 1
                print("FAIL  \(what)")
            }
        }
        /// The Kotlin exception of the NSError that `call` throws. It is a failed check when `call` returns.
        func kotlinException(of what: String, _ call: () async throws -> Any) async -> Any? {
            do {
                let result = try await call()
                check(false, "\(what) throws, but it returned \(result)")
                return nil
            } catch {
                let nsError = error as NSError
                check(nsError.domain == "KotlinException", "\(what) is an NSError of domain KotlinException (\(nsError.domain))")
                return nsError.userInfo[kotlinExceptionKey]
            }
        }
        func checkUnresolvedHost(_ exception: Any?, _ what: String) {
            let reason = (exception as? CoapException)?.reason.name ?? SmokeFixture.shared.kotlinClassName(value: exception)
            check(reason == "UNRESOLVED_HOST", "\(what) is a CoapException with reason UNRESOLVED_HOST (\(reason))")
        }

        // 1. A configuration with explicit values, set one by one on the builder.
        let builder = CoapClientConfig.Builder()
        builder.preferredBlockSize = KotlinInt(int: 256)
        builder.maxResponseBodySize = 65536
        builder.echoRetry = false
        builder.securityReserve = 0
        builder.observeCancellation = ObserveCancellation.forget
        // Write only in Kotlin (a getter deprecated with ERROR); this line stops compiling if that hides the setter.
        builder.security = SmokeFixture.shared.plainSecurity
        SmokeFixture.shared.applyRequestTimeout(builder: builder, milliseconds: 300)
        let config = builder.build()
        check(config.preferredBlockSize?.intValue == 256, "the builder keeps preferredBlockSize 256")
        check(config.maxResponseBodySize == 65536, "the builder keeps maxResponseBodySize 65536")
        check(config.echoRetry == false, "the builder keeps echoRetry false")
        check(config.securityReserve == 0, "the builder keeps securityReserve 0")
        check(config.observeCancellation == ObserveCancellation.forget, "the builder keeps observeCancellation FORGET")
        check(config.security != nil, "the builder keeps the message security")
        check(
            SmokeFixture.shared.requestTimeoutMilliseconds(config: config) == 300,
            "the builder keeps a request timeout of 300 ms"
        )

        // 2. A request that times out: CoapException as an NSError, not a crash.
        do {
            let target = try CoapUri.Companion.shared.parse(text: unansweredUri)
            let client = try await SmokeFixture.shared.unansweredClient(config: config)
            do {
                let response = try await client.request(request: SmokeFixture.shared.getRequest(uri: target))
                check(false, "a request nobody answers throws, but it returned \(response)")
            } catch {
                let nsError = error as NSError
                let kotlinException = nsError.userInfo[kotlinExceptionKey]
                let name = SmokeFixture.shared.kotlinClassName(value: kotlinException)
                check(nsError.domain == "KotlinException", "the timeout is an NSError of domain KotlinException (\(nsError.domain))")
                check(kotlinException is KcoapException, "the timeout's Kotlin exception is a KcoapException (\(name))")
                if let coapException = kotlinException as? CoapException {
                    check(
                        coapException.reason.name == "RESPONSE_TIMEOUT",
                        "the CoapException's reason is RESPONSE_TIMEOUT (\(coapException.reason.name))"
                    )
                } else {
                    check(false, "the timeout's Kotlin exception is a CoapException (\(name))")
                }
            }
            try await client.close()
        } catch {
            check(false, "setting up the timeout check throws nothing (\(error))")
        }

        // 3. A malformed URI: IllegalArgumentException as an NSError, not a crash.
        do {
            let uri = try CoapUri.Companion.shared.parse(text: malformedUri)
            check(false, "parse throws for \(malformedUri), but it returned \(uri)")
        } catch {
            let nsError = error as NSError
            let kotlinException = nsError.userInfo[kotlinExceptionKey]
            let name = SmokeFixture.shared.kotlinClassName(value: kotlinException)
            check(nsError.domain == "KotlinException", "the malformed URI is an NSError of domain KotlinException (\(nsError.domain))")
            check(
                SmokeFixture.shared.isIllegalArgument(throwable: kotlinException),
                "the malformed URI's Kotlin exception is an IllegalArgumentException (\(name))"
            )
            check(!(kotlinException is KcoapException), "a mistake of the caller is not a KcoapException")
        }

        // 4. A host the client cannot resolve, and a malformed URI in the overload that parses it.
        do {
            let named = try CoapUri.Companion.shared.parse(text: namedUri)
            let client = try await SmokeFixture.shared.unansweredClient(config: config)
            let unresolved = await kotlinException(of: "a host name without a resolver") { try await client.ping(uri: named) }
            checkUnresolvedHost(unresolved, "a host name without a resolver")
            let malformed = await kotlinException(of: "a ping of a malformed URI") { try await client.ping(uri: malformedUri) }
            check(
                SmokeFixture.shared.isIllegalArgument(throwable: malformed),
                "a ping of a malformed URI is an IllegalArgumentException (\(SmokeFixture.shared.kotlinClassName(value: malformed)))"
            )
            try await client.close()
        } catch {
            check(false, "setting up the host checks throws nothing (\(error))")
        }

        // 5. A socket that cannot be bound.
        func bind(host: String, port: Int32) async throws -> KtorUdpTransport {
            try await KtorUdpTransport.Companion.shared.bind(
                host: host,
                port: port,
                maxDatagramSize: KtorUdpTransport.Companion.shared.DEFAULT_MAX_DATAGRAM_SIZE,
                selector: nil,
                loggerFactory: LoggerFactory.Companion.shared.Global,
                receiveBufferSize: nil
            )
        }
        do {
            let transport = try await bind(host: "127.0.0.1", port: 0)
            let port = transport.localEndpoint.port
            let taken = await kotlinException(of: "binding a taken port") { try await bind(host: "127.0.0.1", port: port) }
            let name = SmokeFixture.shared.kotlinClassName(value: taken)
            check(name == "kotlinx.io.IOException", "binding a taken port is an IOException (\(name))")
            try await transport.close()
        } catch {
            check(false, "binding a free port throws nothing (\(error))")
        }
        let unbound = await kotlinException(of: "binding to no host") { try await bind(host: noHost, port: 0) }
        checkUnresolvedHost(unbound, "binding to no host")

        // 6. A security context whose store fails.
        let notDerived = await kotlinException(of: "deriving a context with a full store") {
            try await SecurityContext.Companion.shared.derive(
                parameters: SmokeFixture.shared.securityParameters(),
                crypto: SmokeFixture.shared.crypto,
                sequenceStore: FullStore(),
                persistInterval: 64,
                freshness: FreshnessPolicy.requireProof,
                identity: nil
            )
        }
        let oscoreException = notDerived as? OscoreException
        let oscoreError = oscoreException?.error.name ?? SmokeFixture.shared.kotlinClassName(value: notDerived)
        check(oscoreError == "CONTEXT_NOT_DERIVED", "a full store is an OscoreException with CONTEXT_NOT_DERIVED (\(oscoreError))")
        let cause = SmokeFixture.shared.kotlinClassName(value: oscoreException?.cause)
        check(oscoreException?.cause != nil, "the store's own error is its cause (\(cause))")

        print(failures == 0 ? "Swift smoke test passed" : "Swift smoke test: \(failures) check(s) failed")
        exit(failures == 0 ? 0 : 1)
    }
}
