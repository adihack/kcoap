# kcoap-oscore

Object Security for Constrained RESTful Environments (RFC 8613): end-to-end protection of CoAP
requests and responses that survives proxies and transport changes.

## Using it

With a pre-shared key and nothing to store: both sides derive new keys from it when they first meet and after a restart
of either one ([below](#keys-that-are-new-after-each-restart)):

```kotlin
val crypto = DefaultCryptoBackend()

// Server: one entry for each client, with a Master Secret and a Recipient ID of its own.
val clients = ServerRederivation(
    listOf(
        SecurityContextParameters(masterSecret, senderId = byteArrayOf(0x01), recipientId = byteArrayOf(0x00)),
    ),
    crypto,
)
val server = OscoreServer(clients)

// Client: one object for each server, for as long as the process runs.
val association = ClientRederivation(
    SecurityContextParameters(masterSecret, senderId = byteArrayOf(0x00), recipientId = byteArrayOf(0x01)),
    crypto,
)
val client = OscoreClient(association)
```

Or with a context of your own, whose sequence numbers a store keeps:

```kotlin
val context = SecurityContext.derive(
    SecurityContextParameters(
        masterSecret = secret,
        senderId = byteArrayOf(0x01),
        recipientId = byteArrayOf(0x02),
    ),
    crypto,
    // A pre-shared Master Secret outlives the process, so its sequence numbers must too.
    sequenceStore = FileSequenceNumberStore(dataDirectory),
)

// Client side: protect requests to a peer, verify its responses.
val client = OscoreClient(context)

// Server side: verify requests by 'kid' (and 'kid context'), protect the responses.
val repository = InMemoryContextRepository().apply { add(serverContext) }
val server = OscoreServer(repository)
```

The [getting-started guide](../docs/getting-started.md#which-way-to-take) says when to take which, and when EDHOC.

Both plug into the CoAP stack through `dev.kcoap.coap.security` (`ClientMessageSecurity`,
`ServerMessageSecurity`), at the place RFC 8613 Figure 1 puts OSCORE: below Block-wise and Observe,
above retransmission and deduplication.

The module depends on [kcoap-coap-message](../kcoap-coap-message/README.md) (the message model, the option
codec and that SPI), not on the endpoint stack: OSCORE's API carries no `CoapEndpoint`, `CoapClient` or
`CoapServer`, so a proxy, a gateway or another CoAP stack can call `OscoreClient` and `OscoreServer` on
`CoapMessage`s of its own. An application that runs OSCORE through kcoap's client and server adds
[kcoap-coap](../kcoap-coap/README.md) to its dependencies.

This module verifies, decrypts and reports; kcoap-coap's client and server act on what it reports. So the
fail-closed rules below and the freshness check of Appendix B.1.2 hold only through them. A caller that uses
`OscoreClient` and `OscoreServer` without kcoap-coap takes over these duties of the SPI, which the KDoc in
[`MessageSecurity.kt`](../kcoap-coap-message/src/commonMain/kotlin/dev/kcoap/coap/security/MessageSecurity.kt)
and [`ResponseVerification.kt`](../kcoap-coap-message/src/commonMain/kotlin/dev/kcoap/coap/security/ResponseVerification.kt)
states, or OSCORE fails open:

1. When `UnprotectedRequest.challenge` is not null, send `protectResponse(challenge)` and never process
   `message`: its context cannot yet tell a fresh request from a replay (RFC 8613 §7.4, Appendix B.1.2).
2. Treat null from `unprotectRequest` as an unauthenticated request, and refuse it unless the resource is
   meant to be public (ADR 0008).
3. Act only on `ResponseVerification.Verified`. On `Unverified`, never repeat the request (not even for an
   Echo option), continue a body or end an observation: anyone on the path can send one, and a repeat runs a
   non-idempotent request twice (RFC 8613 §8.2).
4. Assign the token and the Message ID before `protectRequest`, and keep them: OSCORE protects neither, and
   responses are matched by token.
5. Protect every response to a request, each notification and each Q-Block block included, with the same
   `UnprotectedRequest`, and verify every response to a request with the same `ProtectedRequest`.
6. Put a message with the OSCORE option and a Block option together before it comes here, with a bound on its size: a
   proxy cut it (RFC 8613 §4.1.3.4.2, [ADR 0022](../docs/adr/0022-outer-blocks.md)). A block alone does not verify.

`OscoreServer` finds contexts through the `SecurityContextRepository` SPI (`find` by Recipient ID and ID
Context). `MutableSecurityContextRepository` adds `add`, `addIfAbsent` and `remove`, for contexts that come
and go while the server runs: kcoap-edhoc-oscore's `EdhocServer` adds one per completed handshake.
`remove(context)` removes that very context only, so a late removal never takes out a newer context under the same
Recipient ID.

`InMemoryContextRepository` implements it, and tells the contexts apart by how they came
([ADR 0019](../docs/adr/0019-revocation.md)):

| Put in with | Meant for | Kept |
|---|---|---|
| `add` | contexts the application configures, such as pre-shared ones | until they are removed |
| `addIfAbsent` | contexts that peers establish, as `EdhocServer` does | at most `maxEstablishedContexts` (20 000), each for `establishedLifetime` at most (no limit by default) |

A further established context evicts the oldest that verified no request lately, and never one with a live observation;
when all have one, `addIfAbsent` returns false and the handshake fails. An evicted client only runs EDHOC again: on 4.01
"Security context not found", or on 4.00 "Decryption failed" once the server gave its Recipient ID to another client.

```kotlin
val contexts = InMemoryContextRepository(maxEstablishedContexts = 50_000, establishedLifetime = 30.days)
```

An observation lasts as long as the repository finds the context of its registration, and `OscoreServer` asks before
each notification. So a repository of your own returns the same `SecurityContext` instance for as long as the context is in
force, and answers quickly.

Through kcoap-coap's client and server, both fail closed
([ADR 0008](../docs/adr/0008-fail-closed-message-security.md)):

- `OscoreClient` fails a request its `ClientContextResolver` finds no context for with
  `MessageSecurityException`, which kcoap-coap's client reports as `CoapException.Reason.SECURITY` with it as
  cause, before anything is sent; `OscoreClient(resolver, allowUnprotected = true)` sends such requests in
  plain CoAP instead, except for the later blocks of a call that began under OSCORE, which fails. Unprotected 4.xx and 5.xx responses (RFC 8613 §8.2) are handed to the stack as
  `ResponseVerification.Unverified`, which acts on nothing in them: the request fails with
  `CoapException.Reason.UNVERIFIED_RESPONSE`. Any other unprotected response is dropped.
- A client of several servers has a context for each, and the `ClientContextResolver` chooses by the `peer`. Behind a
  proxy (`CoapClientConfig.proxy`) the peer is the proxy for all of them, and the server is
  `request.proxiedOrigin(peer)`:
  `OscoreClient({ proxy, request -> servers[request.proxiedOrigin(proxy)]?.contextFor(proxy, request) })`, where
  `servers` has a `ClientRederivation` for the `CoapUri` of each server.
- A client with a response cache (`CoapClientConfig.responseCache`) keeps the responses of every `SecurityContext` apart
  ([ADR 0020](../docs/adr/0020-response-cache.md)): one obtained under a context is served only while the
  `ClientContextResolver` finds that same object, not for another context with the same server, one derived again, or
  an unprotected request. The resolver is asked once more for each GET and FETCH then. A cached response takes no
  sequence number.
- A server with `security = OscoreServer(...)` refuses requests without OSCORE on every resource that is not
  `AccessPolicy.Public` (`CoapServerConfig.defaultAccess`). Each verified request carries its context's
  `SecurityContext.identity`: the `OscoreIdentity` (Recipient ID, ID Context) unless the context was derived
  with an `identity` of its own, or by EDHOC (an `EdhocIdentity` with the peer credential).

`OscoreException`, with its `OscoreError`, is a `KcoapException` (kcoap-common), the root of every protocol's
exception in kcoap; `OscoreClient` and `OscoreServer` convert it to the `MessageSecurityException` of the
message-security SPI, which lists that exception and `CancellationException` in `@Throws` for every override.
`SecurityContext.derive` throws `OscoreException` with `OscoreError.CONTEXT_NOT_DERIVED` when the application's
`SequenceNumberStore` or crypto backend fails, a full disk or a locked device included, with their exception as `cause`.
It lists `KcoapException` and `CancellationException`, so Swift catches that with `try`. kcoap-edhoc-oscore's
`EdhocClientHandshake` and `EdhocServer` make an `EdhocException` of it.

`SecurityContext` never exposes its keys or its Common IV, and it does not keep the Master Secret. `toString()` shows only
the identifiers. `SecurityContextParameters.masterSecret()` returns a copy for provisioning code, and `destroy()` wipes the
Master Secret and Salt when no more contexts are to be derived from them.

## Sequence numbers and freshness

AES-CCM is broken when one key encrypts twice under the same nonce, and OSCORE nonces come from the
Sender Sequence Number. A context that restarts at 0 with the same key reuses nonces, so
`SecurityContext.derive` has no default store. The caller chooses one, or takes `ClientRederivation` and
`ServerRederivation`, whose keys are never the same twice:

| Where the keys come from | `sequenceStore` | `FreshnessPolicy.AUTO` (the default) |
|---|---|---|
| A provisioned Master Secret, used across restarts, without Appendix B.2 | a durable store (recipes below) | the first request after every start is answered with an Echo challenge (Appendix B.1.2) |
| EDHOC (`EdhocSession.oscoreContext()` in `kcoap-edhoc-oscore`) | `EphemeralSequenceNumberStore`, its default; the context ends with the process, so run EDHOC again after a restart | trusted from the start: the keys are new |
| Tests | `EphemeralSequenceNumberStore` | trusted, unless the same store derives the context again |

- **Appendix B.1.1.** The context reserves `persistInterval` numbers (64 by default) per write. Every
  number it hands out is below a limit that `store()` has already returned for. If `store()` throws or
  is cancelled, nothing is handed out, and the next message writes again. A restart skips at most one
  block.
- **Appendix B.1.2.** The replay window is never persisted. With `AUTO`, a context requires the Echo
  proof when it was restored from its store, or when its store is anything but the ephemeral one: an
  earlier run may have accepted requests without persisting a number, because a response that reuses
  the request nonce takes none. `REQUIRE_PROOF` and `ASSUME_FRESH` override the choice. The challenge
  reaches the stack as `UnprotectedRequest.challenge`, and its own Partial IV comes from the durable
  counter. Every challenge repeats the same Echo value until a request returns it, so a replayed
  request cannot revoke the value the client is about to send back.
- **One live context per store and name.** Deriving again from the same store is a restore: discard
  the previous context first. Two live contexts with the same keys would hand out the same numbers, so a
  context reads the store before it reserves a block and fails when another one has written there. Two
  derivations at the same time may both start at 0, which nothing detects in time.
- **A store for each server, from the start.** The name is made of the Sender ID, Recipient ID and ID Context
  alone. A client whose servers all gave it the same ones, as in the examples here, has several contexts of one
  name, so it needs a store for each, such as a directory per server. In one store, one of them fails. Do not move
  a context that has sent messages to an empty store, where it starts at 0 again. Give it a copy of the old one, or
  new keys. If kcoap 0.1.0 wrote the old one for several servers, only new keys will do: that version did not
  notice, and may have kept the lower number.

### Keys that are new after each restart

RFC 8613 Appendix B.2 ([ADR 0027](../docs/adr/0027-oscore-rederivation.md)). It is off unless you use
`ServerRederivation` and `ClientRederivation`, and both sides need it. The other side can also be libcoap, with
`rfc8613_b_2`.

1. The client sends its first request under keys made of the Master Secret and a random string.
2. The server does not know that context. It verifies the request, passes it to nobody, and answers with a protected
   4.01 and a random string of its own.
3. The client makes new keys of both strings and one more, and sends the request again. The server processes it, and
   both go on with these keys.

kcoap-coap's client does step 3 by itself. The same happens when a server that restarted gets a request in a context it
no longer knows, and when either side has used up its sequence numbers.

| | |
|---|---|
| Recorded messages | None is processed, before or after a restart of either side: the new keys need a random string of the side that restarted |
| Late messages | The request of step 3 is at most 186 seconds old, by a clock of the server that may stand still while the device sleeps. Somebody on the path can hold back a later one for longer; a resource that must not run late asks for [fresh requests](../docs/guide-client-server.md#fresh-requests) |
| Forward secrecy | **None.** Whoever learns the Master Secret can read every session recorded before. EDHOC has it |
| Random numbers | Both sides depend on them. Without a good source, use a store |
| Observations | They end with the keys, and no message says so. Over UDP `observe` finds out when it registers again after the Max-Age, and fails; `observeWithRetry` [goes on](../docs/guide-client-server.md#observing-for-good) |
| A POST or PATCH when the server restarted | It ends with `CoapException.Reason.UNVERIFIED_RESPONSE`: the server may have run it before the restart, when somebody on the path held the response back. Every other method goes again by itself |
| No-Response for everything | Such a request fails until another one got a response. After a restart of the server they are lost without a sign, except for Confirmable ones over UDP, and those too when the server, or a slow network behind a proxy, takes longer than a second. Ask for a response from time to time |
| Q-Block | A body waits for a request under way that brings the first keys, for 93 seconds at most, and goes in RFC 7959 blocks if there is none. A restart of the server ends one that is under way |
| Two processes with one Sender ID | They take the context away from each other with every request |
| On the wire | 25 bytes in each request, and one more round trip for the first request after a restart; two more with libcoap's server, which asks for an Echo option as well unless `rfc8613_b_1_2` is off |

**What an attacker can cause.** The server keeps one context and two keys at most for each client you added, whatever
arrives, and only a request that answers the server's own random string replaces a context. A forged request with a
known `kid` costs it a key derivation and a failed decryption, and a recorded one two derivations and an answer. The
client believes nothing that does not verify.

**With libcoap**, a restart costs more:

- *Its server restarted.* It answers the next request with an unprotected error or not at all, so that one fails with
  `UNVERIFIED_RESPONSE` or a timeout. The one after it brings the new keys, but a POST or PATCH fails once more. When
  requests keep failing, call `ClientRederivation.renew()` and go on with a new `CoapClient`: libcoap expects a client
  to begin once in a session, and that is its address and port.
- *kcoap's server restarted.* libcoap's client runs the exchange when a session begins, so one that goes on running
  needs a new session. The interop tests start a new `coap-client` each time and do not cover that.

`ServerRederivation.add` and `remove` change the clients while the server runs. All of them are in memory: it does not
look clients up in a database. It is a repository of its own. A server that has contexts with a store or from EDHOC as
well needs a `SecurityContextRepository` that asks for those first, and Recipient IDs that no two clients share:

```kotlin
val both = SecurityContextRepository { recipientId, idContext ->
    contexts.find(recipientId, idContext) ?: clients.find(recipientId, idContext)
}
```

### Writing a durable store

`SequenceNumberStore` is an SPI the application supplies, because durable storage differs per runtime.
Whatever the runtime, `store()` returns only when the value is on stable storage. A value written halfway
must never be read back, and the stored value never goes back. `load()` returns exactly what was stored last, since a
context stops when it finds another value than its own. Keep the file out of backups that can be
restored onto a device: an older value brought back is exactly a nonce reuse.

**JVM and Android.** One file per context, written to a temporary file, forced to disk, then renamed
over the old one:

```kotlin
class FileSequenceNumberStore(private val directory: Path) : SequenceNumberStore {
    private val isWindows = System.getProperty("os.name").orEmpty().startsWith("Windows")
    private val lock = Mutex()

    override suspend fun load(contextName: String): Long? = lock.withLock {
        withContext(Dispatchers.IO) {
            val file = directory.resolve("$contextName.seq")
            if (Files.exists(file)) Files.readAllBytes(file).decodeToString().trim().toLong() else null
        }
    }

    override suspend fun store(contextName: String, limit: Long) {
        lock.withLock {
            withContext(Dispatchers.IO) {
                val temporary = directory.resolve("$contextName.seq.tmp")
                FileChannel.open(temporary, CREATE, WRITE, TRUNCATE_EXISTING).use { channel ->
                    channel.write(ByteBuffer.wrap(limit.toString().encodeToByteArray()))
                    channel.force(true) // the new value is on disk
                }
                // Readers see the old value or the new one, never a torn one.
                val file = directory.resolve("$contextName.seq")
                Files.move(temporary, file, ATOMIC_MOVE, REPLACE_EXISTING)
                // The rename is on disk too. Windows cannot open a directory, so there the renamed file is forced.
                val renamed = if (isWindows) FileChannel.open(file, WRITE) else FileChannel.open(directory, READ)
                renamed.use { it.force(true) }
            }
        }
    }
}
```

Create the directory once, when you set the application up. The store does not do it, and `SecurityContext.derive` fails
without it: a directory that is missing later may be on a volume that is not mounted, and an empty store starts at zero.

On Android, put the directory under `Context.noBackupFilesDir`, which Auto Backup skips. `java.nio.file`
needs API 26, kcoap's minSdk; the value is read as bytes because `Files.readString` came only with API 33.
[samples/android-consumer](../samples/android-consumer/README.md) compiles this store at API 26.
`FileSequenceNumberStoreTest` runs it on real files, also in a process that is killed at any moment and started again.

**iOS, macOS and Linux.** The same steps over POSIX, from Kotlin/Native:

```kotlin
@OptIn(ExperimentalForeignApi::class)
class PosixSequenceNumberStore(private val directory: String) : SequenceNumberStore {
    private val lock = Mutex()

    override suspend fun load(contextName: String): Long? = lock.withLock {
        withContext(Dispatchers.IO) {
            val path = "$directory/$contextName.seq"
            val file = open(path, O_RDONLY)
            if (file < 0 && errno == ENOENT) return@withContext null
            check(file >= 0) { failed("open", path) }
            try {
                val bytes = ByteArray(20)
                val count = bytes.usePinned { read(file, it.addressOf(0), bytes.size.convert()) }.toInt()
                check(count >= 0) { failed("read", path) }
                bytes.decodeToString(0, count).trim().toLong()
            } finally {
                close(file)
            }
        }
    }

    override suspend fun store(contextName: String, limit: Long) {
        lock.withLock {
            withContext(Dispatchers.IO) {
                val path = "$directory/$contextName.seq"
                val temporary = "$path.tmp"
                val file = open(temporary, O_CREAT or O_WRONLY or O_TRUNC, OWNER_ONLY)
                check(file >= 0) { failed("open", temporary) }
                try {
                    val bytes = limit.toString().encodeToByteArray()
                    val count = bytes.usePinned { write(file, it.addressOf(0), bytes.size.convert()) }.toInt()
                    check(count == bytes.size) { failed("write", temporary) }
                    flush(file, temporary) // the new value is on disk
                } finally {
                    close(file)
                }
                // Readers see the old value or the new one, never a torn one.
                check(rename(temporary, path) == 0) { failed("rename", path) }
                val parent = open(directory, O_RDONLY)
                check(parent >= 0) { failed("open", directory) }
                try {
                    flush(parent, directory) // the rename is on disk too
                } finally {
                    close(parent)
                }
            }
        }
    }

    // On iOS and macOS: fcntl(file, F_FULLFSYNC), since fsync leaves the value in the drive's cache there.
    private fun flush(file: Int, path: String) = check(fsync(file) == 0) { failed("fsync", path) }

    private fun failed(call: String, path: String) = "$call of $path failed: ${strerror(errno)?.toKString()}"

    private companion object {
        const val OWNER_ONLY = 0x180 // 0600, which only the owner reads and writes
    }
}
```

The functions come from `platform.posix`. On iOS and macOS, change `flush` as its comment says, and use a directory in
Application Support with `NSURLIsExcludedFromBackupKey` set. Do not use `NSUserDefaults`, which promises nothing about
durability when a call returns. `PosixSequenceNumberStoreTest` runs the class on real files, on Linux, macOS and the iOS
simulator.

**Browsers.** Store the limits in IndexedDB, in a transaction opened with `{ durability: "strict" }`.
`store()` resumes only on the transaction's `complete` event. Ask for `navigator.storage.persist()`.
Even then, a user can clear site data.

**Node.js.** The file steps with `fs.promises`: `filehandle.sync()` before the rename.

A store that loses its data returns null for a context that was used before, and the context starts
at 0 again. The library cannot detect this. Deployments that cannot keep storage reliable, such as
browsers holding a pre-shared Master Secret, need keys that are new per session: EDHOC, or
[Appendix B.2](#keys-that-are-new-after-each-restart).

## What is implemented

| RFC 8613 | Feature |
|---|---|
| §3.2 | Context derivation (HKDF, any COSE AEAD from `kcoap-crypto`) with Master Salt and ID Context; the copies of the Master Secret and Salt and the PRK are wiped afterwards |
| §3.2.2, §7.4 | Replay window (RFC 6347 sliding window, 32 by default), atomic check and update |
| §7.4 | One response per request, also when it carries a Partial IV. A request carrying an Inner Q-Block1 or Q-Block2 option (RFC 9177) takes the several responses of its body: at most one with the request's nonce, every other with a Partial IV new in a replay window of that request, of the context's size. Outside RFC 8613's single-response model, so the CoAP stack uses it only where both sides opt in (`withMessageSecurity`). §7.4.1 for a registration carrying Inner Q-Block (RFC 9177 §4.5), whose notification bodies come one notification per block: its notifications are checked against a replay window of the registration rather than only above the Notification Number, every Partial IV that verified is recorded as received before freshness is decided, and below the Notification Number only blocks of the freshest body (the ETag of the block holding it) pass |
| §4 | Inner/Outer option split from the option registry; unknown options are Class E |
| §4.1.3.3 | Proxy-Uri decomposition |
| §4.1.3.4, §8.2.1, §8.4.1 | Inner Block-wise, and Outer Block-wise of proxies: the CoAP stack does both, above and below this module ([ADR 0022](../docs/adr/0022-outer-blocks.md)). MAX_UNFRAGMENTED_SIZE is `CoapEndpointConfig.maxUnfragmentedSize`: larger messages go in Inner Blocks, and are dropped when a proxy's blocks add up to more |
| §4.1.3.5 | Observe: Inner and Outer, FETCH / 2.05 outer codes, notification Partial IVs, freshness and replay of notifications. Without Inner Q-Block notifications are taken in strictly increasing Partial IV order. With it, freshness is per body (§4.1.3.5.2): the body whose block holds the highest Partial IV is the freshest, and its other blocks are taken in any order. The notification without a Partial IV counts as the oldest, so once a later one was taken it is dropped |
| §4.1.3.6 | A request that wants no response says so in an Outer No-Response too when it goes to a proxy, which would keep a place for the answer otherwise |
| §4.1.3.7 | A message that has an OSCORE option already is not protected again (`OscoreError.ALREADY_PROTECTED`) |
| §4.2 | Outer Code POST / 2.04 |
| §5 | COSE_Encrypt0, nonce construction, AAD (Enc_structure over aad_array) |
| §6 | OSCORE option compression ('kid', 'kid context', Partial IV) |
| §7.2.1 | Sequence numbers below 2^40. When the last one is used the context stops for good: it protects nothing more, also not a response that would take its request's nonce, and a server answers further requests with 4.01 as if it had no context, so that the client gets a new one |
| §8 | Request and response protection and verification, error responses with the RFC's diagnostics (`OscoreError`, whose set may gain constants, so a `when` over it keeps an `else` branch). Unprotected responses are not authenticated: the client passes the unprotected 4.xx and 5.xx errors (§8.2) on to a request that takes one response, and to a request carrying Inner Q-Block only 4.00, 4.01 and 5.xx without Echo or a block option, which end its body; every other one would steer the body from outside OSCORE (RFC 9177 §11) and is dropped |
| App. B.1.1 | Sequence-number persistence through the application's `SequenceNumberStore`: blocks reserved ahead, each durable before its first number is used; a failed or cancelled write hands out nothing and is retried |
| App. B.1.2 | Echo freshness proof for contexts whose replay window may be lost (`FreshnessPolicy`, `AUTO` by default), surfaced to the stack as `UnprotectedRequest.challenge` |
| App. B.2 | New keys after a restart of either side (`ServerRederivation`, `ClientRederivation`), with the R2 of B.2.1, which a server recognizes without a list of them. Response #1 is an `UnprotectedRequest.challenge`, too |

Not yet: OSCORE over HTTP (§11). Left out: protected signaling messages (§4.3, a MAY;
[ADR 0027](../docs/adr/0027-oscore-rederivation.md)). kcoap sends them unprotected and answers a protected one with an
error.

## Verified by

- RFC 8613 Appendix C.1 to C.8: every key, IV, nonce, `info`, AAD and protected message, byte for byte,
  on both the client and the server side.
- End-to-end exchanges through the SPI, Observe ordering and replay, every error path.
- The end of the sequence numbers (§7.2.1): the last one works, then a server answers 4.01 and protects nothing, also
  through a client and a server; a message with an OSCORE option is not protected, and one inside gets 4.02; numbers
  and the replay window used from many threads (`OscorePartsTest`, `OscoreOverLinksTest`).
- Outer Blocks (§4.1.3.4.2) with real keys through a proxy that cuts requests and responses, on top of Inner Blocks too:
  three clients at once, a replayed and a changed block, and MAX_UNFRAGMENTED_SIZE on both sides (`OscoreOuterBlockTest`).
- Q-Block bodies (RFC 9177) under OSCORE: the blocks of a set in any order, a replayed block, a second
  response to a request without Q-Block, a block beyond the window, forged blocks, unprotected errors handed
  on as unverified and other unprotected responses dropped (`OscoreQBlockTest`, every target); kcoap's Q-Block
  client and server through the stack on the in-memory network, both ways, with a replayed block on the wire,
  an unprotected 4.02 and 4.08 injected on a body's tokens, which end the body as unverified and steer
  nothing (ADR 0008), a restarted server's B.1.2 challenge and 10 % loss over 10 seeds each way
  (`OscoreQBlockEndToEndTest`).
- Q-Block2 notification bodies (RFC 9177 §4.5) under OSCORE: the blocks of a body in any order for Q-Block2 and
  Q-Block1 FETCH registrations, replayed blocks, a block of an older body, a stale whole body, an older
  notification of one message, a stale notification that is a replay once its body becomes the freshest, the
  window edge, and the strict order without Q-Block (`OscoreQBlockTest`, every target); through the stack,
  notification bodies at 10 % loss with 20 to 50 ms of latency over 5 seeds (every body whole, in order, once,
  no genuine block refused), a held-back older body and a replayed newer one never delivered, and a protected
  observation that falls back to Inner Block2 when the server does not opt in (`OscoreQBlockEndToEndTest`).
- Appendix B.1.1 and B.1.2 under simulated restarts:
  - a recording store and AEAD show that every Partial IV is durable before its nonce is used;
  - stores that throw, before or after the write, are cancelled mid-write, or always fail never let a
    restarted context reuse a number;
  - a restored server challenges, also for a request it accepted before the restart, and its
    challenge's Partial IV is above every one it used before;
  - each `FreshnessPolicy` is tested for new, restored, re-derived and durable contexts;
  - a request replayed between a challenge and its answer gets the same Echo value, and the answer
    still proves freshness;
  - a store that fails while a context is derived is the cause of an `OscoreException` before any key exists, and a
    backend that cannot build the AEAD gets its keys wiped.
- Appendix B.2 (`RederivationTest`, `RederivationOverLinksTest`, `RederivationStressTest`, every target): each step
  against a peer that does what the text says and is written out in the test; copies of both requests before and after a
  restart, on several threads, and with one held between two steps while another finishes; forged, malformed and late
  random strings; what a message costs the server, and that nothing of it stays. Through client and server, over
  datagrams and connections: a restart of the server during an upload in blocks, an observation and a Q-Block upload;
  requests at the same time; `RequestFreshness`; No-Response.
- `EphemeralSequenceNumberStore` shared by parallel contexts on `Dispatchers.Default`: every number once,
  and none used before it was stored.
- `InMemoryContextRepository` as a `MutableSecurityContextRepository`: replacing `add`, `addIfAbsent` that never
  replaces, `remove` of that very context only (a replaced one leaves its successor), and a request without
  'kid context' finding the only context of its Recipient ID; the bound, the lifetime and which context is evicted
  (`InMemoryContextRepositoryTest`).
- Observations through kcoap-coap's server, over datagrams and connections: they end when their context is removed, replaced
  or expires, or when the policy refuses the client (`OscoreOverLinksTest`).
- Through kcoap's forward proxy (`OscoreThroughProxyTest`): the Appendix B.1.2 challenge, bodies in blocks, observations
  of two clients and their deregistration, a client that is gone, requests that want no response, and loss on both sides.
- The log at TRACE shows no path, query, payload or key of a protected exchange, and nothing an attacker sends is logged
  above DEBUG (`OscoreLoggingTest`).
- The endpoint fuzzer of kcoap-coap with OSCORE in front (`OscoreEndpointFuzzTest`,
  [testing.md](../docs/testing.md#fuzzing-a-running-client-and-server)): changed and replayed messages, restarted servers,
  and contexts that are lost and derived anew all the time (Appendix B.2).
- The OSCORE interop test specification of the CoRE WG, cases 0 to 17 in both roles against libcoap
  (`OscoreTestSpecInteropTest`): the exchanges, an ID Context, and the errors of §8.2 and §8.4.
- Interop with libcoap v4.3.5b in both directions, raw and through the CoAP stack, including B.1.2 challenges both ways,
  Appendix B.2 with restarts of either side (`RederivationInteropTest`), and Q-Block under OSCORE: Inner Block1 and
  Block2 with the defaults; libcoap's single protected response per request, which breaks Q-Block2 bodies once
  `withMessageSecurity` is on, is pinned (`interop/README.md`).
