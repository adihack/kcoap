# Performance

What a kcoap server does per second on the JVM, what a request costs, that nothing grows while it runs, and what to
set for thousands of devices. All numbers come from the load generator `kcoap-load`, and [testing](testing.md#load)
says how to run it. They are measurements of one machine on one night, not promises, and nothing in CI compares new
ones with them.

[How it was measured](#how-it-was-measured) · [Requests](#requests-per-second-and-latency) ·
[Bodies](#bodies-of-100-kb) · [The soak](#the-soak) · [Thousands of devices](#thousands-of-devices)

## How it was measured

- **Machine**: Intel Core i9-13980HX, 30 of its hardware threads visible, 62 GB, Linux 7.0, JDK 21.0.13 with its
  defaults (G1), 25 December 2026. The server and the clients are two processes on it that talk over the loopback
  interface, so there is no network in the latency, and both compete for the same processor.
- **Load on the machine**: other builds ran at the same time, with a load average of 32 to 57 during the two large
  tables and of 35 to 83 during the comparison of the library before and after. The best and the worst of three rounds
  differ accordingly:

  | | In half of the cases, at most by a factor of | At worst |
  |---|---|---|
  | Requests per second | 1.5 | 3.7 |
  | p99 latency | 1.8 | 12 |
  | CPU time per request | 1.2 | 2.8 |
  | Allocated bytes per request | 1.02 | 1.35 |

  So compare the allocations first, then the CPU time. An idle machine should do better in all but the allocations.
- **Method**: every client has a socket of its own and one request under way (NSTART, RFC 7252 §4.7), and sends the
  next when the answer has come and its body is checked. Each case warms up for two seconds and is measured for three;
  the tables show the median of three rounds. Server and client have 512 MB of heap each. The server has bounds and
  a receive buffer that 256 clients in a tight loop do not reach, since a full bound would be measured otherwise.
- CPU time is that of all threads of the process, with the garbage collector and the JIT compiler. Allocations are those
  of all threads (`ThreadMXBean`).
- **Library**: 0.2.0 was still in work, so each number belongs to a commit:

| Numbers | Commit |
|---|---|
| Requests, bodies of 100 KB | `ba2de2c5` |
| The library before and after | `756c089`, with the later transport module, which the program needs, and `be4d3777` |
| The long soak | `be4d3777` |
| The short soak | `10992c6a` |
| Thousands of devices | `cc6f91c0` over UDP, `74726919` over TCP |

`be4d3777`, `cc6f91c0` and `74726919` were measured on the branch they were written on, before it was rebased: on
`df09f473`, `756c089` and `3e713f0b`. What was merged in between was not in those runs.

## Requests per second and latency

A GET with a response of 32 bytes, except where the table says otherwise.

| Case | Clients | Requests per second | p50 ms | p99 ms | Server CPU µs | Server kB | Client CPU µs | Client kB |
|---|---|---|---|---|---|---|---|---|
| `get-udp` | 1 | 4,524 | 0.21 | 0.4 | 271 | 12.6 | 269 | 17.5 |
| `get-udp` | 16 | 17,794 | 0.71 | 1.9 | 422 | 12.6 | 466 | 17.4 |
| `get-udp` | 256 | 21,937 | 11.38 | 19.1 | 439 | 12.5 | 476 | 17.3 |
| `get-udp-oscore` | 1 | 3,467 | 0.28 | 0.5 | 394 | 21.2 | 382 | 28.8 |
| `get-udp-oscore` | 16 | 15,201 | 0.97 | 4.0 | 449 | 20.5 | 683 | 28.6 |
| `get-udp-oscore` | 256 | 15,623 | 16.23 | 22.9 | 487 | 20.4 | 694 | 28.4 |
| `get-tcp` | 1 | 2,634 | 0.34 | 1.2 | 516 | 16.2 | 461 | 18.9 |
| `get-tcp` | 16 | 13,353 | 0.93 | 5.2 | 505 | 14.7 | 566 | 18.5 |
| `get-tcp` | 256 | 45,261 | 4.73 | 18.7 | 201 | 14.5 | 224 | 17.2 |
| `get-tcp-oscore` | 1 | 3,213 | 0.30 | 0.5 | 372 | 23.1 | 413 | 30.3 |
| `get-tcp-oscore` | 16 | 15,346 | 0.89 | 4.1 | 553 | 22.6 | 667 | 29.9 |
| `get-tcp-oscore` | 256 | 15,664 | 16.22 | 23.3 | 566 | 23.1 | 638 | 29.5 |
| `get-ws` | 1 | 2,193 | 0.45 | 0.7 | 661 | 16.6 | 558 | 22.3 |
| `get-ws` | 16 | 12,819 | 1.00 | 5.0 | 621 | 16.0 | 706 | 21.9 |
| `get-ws` | 256 | 39,974 | 5.54 | 19.5 | 245 | 15.8 | 260 | 20.6 |
| `edhoc-udp` | 1 | 94 | 10.71 | 12.4 | 10,328 | 164.7 | 5,672 | 197.6 |
| `edhoc-udp` | 16 | 1,094 | 13.86 | 29.0 | 6,187 | 159.4 | 6,147 | 197.3 |
| `edhoc-udp` | 256 | 930 | 295.35 | 533.5 | 6,448 | 151.4 | 5,530 | 190.6 |
| `notify-udp` | 1 | 3,696 | 0.26 | 0.4 | 522 | 20.5 | 473 | 24.7 |
| `notify-udp` | 16 | 14,420 | 0.65 | 1.3 | 400 | 9.3 | 534 | 8.8 |
| `notify-udp` | 256 | 19,766 | 6.57 | 16.0 | 327 | 8.6 | 614 | 7.8 |
| `notify-tcp` | 1 | 3,378 | 0.28 | 0.5 | 484 | 19.6 | 461 | 20.0 |
| `notify-tcp` | 16 | 29,024 | 0.42 | 0.7 | 239 | 6.7 | 353 | 5.5 |
| `notify-tcp` | 256 | 80,595 | 1.74 | 6.3 | 101 | 5.8 | 140 | 4.5 |

CPU time and allocated kilobytes are per request.

`edhoc-udp` is a new client each time: a socket, EDHOC with message_3 in a request of its own, and the end of it.
`notify` has every client observe one resource; a change notifies all of them, and the next change comes when the last
has arrived.

## Bodies of 100 KB

A GET (`down`) or a PUT (`up`) of 100,000 bytes, block-wise in blocks of 1,024 bytes over UDP (RFC 7959), 98 round
trips, and in blocks of 8 KB over TCP and WebSocket (BERT, RFC 8323 §6).

| Case | Clients | Bodies per second | p50 ms | p99 ms | Server CPU ms | Server kB | Client CPU ms | Client kB |
|---|---|---|---|---|---|---|---|---|
| `down-udp` | 1 | 43 | 23 | 30 | 29.6 | 2,229 | 27.8 | 2,055 |
| `down-udp` | 16 | 166 | 97 | 123 | 45.1 | 2,204 | 44.2 | 2,021 |
| `down-udp` | 256 | 256 | 1,449 | 1,593 | 38.5 | 1,913 | 37.7 | 1,817 |
| `down-udp-oscore` | 1 | 31 | 32 | 41 | 39.4 | 4,082 | 36.4 | 4,039 |
| `down-udp-oscore` | 16 | 140 | 116 | 211 | 47.3 | 3,948 | 65.0 | 4,002 |
| `down-udp-oscore` | 256 | 171 | 1,720 | 1,885 | 45.4 | 3,542 | 61.2 | 3,657 |
| `down-tcp` | 1 | 188 | 5.3 | 8.1 | 7.3 | 1,367 | 7.1 | 1,308 |
| `down-tcp` | 16 | 1,134 | 13.4 | 26 | 8.5 | 1,327 | 9.2 | 1,300 |
| `down-tcp` | 256 | 1,142 | 240 | 326 | 7.6 | 1,294 | 7.4 | 1,251 |
| `down-ws` | 1 | 126 | 7.9 | 12.2 | 11.0 | 1,358 | 8.5 | 1,124 |
| `down-ws` | 16 | 601 | 26 | 42 | 10.8 | 1,344 | 11.4 | 1,118 |
| `down-ws` | 256 | 1,090 | 248 | 324 | 8.7 | 1,329 | 7.6 | 1,081 |
| `up-udp` | 1 | 45 | 23 | 29 | 30.5 | 2,096 | 28.0 | 2,281 |
| `up-udp` | 16 | 170 | 94 | 117 | 45.2 | 2,078 | 44.5 | 2,249 |
| `up-udp` | 256 | 256 | 1,540 | 1,571 | 42.5 | 1,938 | 39.7 | 1,930 |
| `up-udp-oscore` | 1 | 31 | 32 | 42 | 37.7 | 3,816 | 37.6 | 4,360 |
| `up-udp-oscore` | 16 | 137 | 116 | 152 | 47.9 | 3,728 | 70.9 | 4,307 |
| `up-udp-oscore` | 256 | 171 | 1,757 | 1,797 | 47.1 | 3,582 | 66.5 | 3,913 |
| `up-tcp` | 1 | 148 | 5.9 | 18.8 | 8.7 | 1,485 | 8.0 | 1,496 |
| `up-tcp` | 16 | 843 | 18.2 | 35 | 10.2 | 1,460 | 9.8 | 1,486 |
| `up-tcp` | 256 | 1,319 | 203 | 247 | 7.6 | 1,424 | 7.5 | 1,415 |

CPU time and allocated kilobytes are per body.

The load generator found two kinds of waste, and both are gone from 0.2.0. The server and the client copied the whole
body for each of its blocks, 50 MB for a body of 100 KB; now each block is cut out of one array. And AES-CCM asked the
platform for one block of 16 bytes at a time, for each of which the JDK computes the AES key schedule again; now a message
takes two calls. The library before and after, measured in turn in five rounds:

| Case, 16 clients | Server CPU ms | Server kB | Client CPU ms | Client kB |
|---|---|---|---|---|
| `get-udp` | 0.26 → 0.18 | 11.5 → 11.2 | 0.26 → 0.25 | 15.5 → 15.4 |
| `get-udp-oscore` | 0.31 → 0.31 | 21 → 19.6 | 0.43 → 0.40 | 28 → 27 |
| `get-tcp` | 0.27 → 0.26 | 13.5 → 13.5 | 0.30 → 0.31 | 17.1 → 17.0 |
| `down-udp` | 56 → 33 | 50,116 → 2,172 | 32 → 36 | 2,036 → 1,962 |
| `down-udp-oscore` | 81 → 36 | 54,598 → 3,870 | 65 → 41 | 6,780 → 3,900 |
| `down-tcp` | 10.1 → 5.8 | 9,090 → 1,324 | 8.9 → 6.0 | 1,388 → 1,287 |
| `up-udp` | 26 → 26 | 2,175 → 2,032 | 34 → 29 | 3,311 → 2,185 |
| `up-udp-oscore` | 61 → 33 | 8,118 → 3,652 | 62 → 43 | 8,321 → 4,221 |
| `up-tcp` | 5.6 → 5.5 | 1,555 → 1,453 | 6.3 → 5.4 | 2,767 → 1,480 |

A profile of protected GETs of 32 bytes shows no single place that is worth more work: OSCORE takes a quarter of the
server's time, half of it in AES, and the rest is spread over coroutines, sockets and the server's checks.

## The soak

`kcoap-load soak` ran for 65 minutes with a heap of 256 MB and the protocol's own lifetimes: 48 clients over UDP,
TCP, WebSocket and a proxy that loses 5 % of the datagrams and repeats 5 %, each way plain, with OSCORE and after EDHOC.
They request, send, fetch and observe, cancel, leave, vanish and come back ([testing](testing.md#load) lists it all).

| | Before the load | Under load | After it |
|---|---|---|---|
| Heap in use after a collection | 9.3 MB | 71 to 99 MB | 27.4 MB |
| Threads | 39 | 75 | 39 |
| File descriptors | 68 | 130 to 156 | 68 |

Nothing grew under load: the heap stayed between those bounds in every ten minutes, once the deduplication cache had all
of its 50,000 entries. 322,000 calls ended, 22,000 of them cancelled on purpose. The others got the right answer, except
for nine that timed out behind the lossy proxy and 89 Non-confirmable GETs, which nobody sends again when one is lost. No
POST took effect twice.

What the run found is in the last column. An idle server kept 32 uploads and 216 response bodies, 18 MB, long after they
had expired, because it looked for expired ones only when the next transfer started. It drops them by itself now
(`10992c6a`).

A run of six minutes on that commit passed, with `--latency=5`, so that messages are remembered for a minute: 29,000
calls, a heap of 32 to 49 MB under load and of 10.4 MB after it, against 8.9 MB before, 39 threads and 68 descriptors
before and after, and no transfer left. Unlike the long run, it had clients with EDHOC renew their OSCORE context now
and then. Six uploads of 100 KB, of some 900, were under way when that happened and ended with 4.08: their next block
went out in the new context, and the server keeps an upload under the one it began in. All blocks of a body go in one
context now. Another run of six minutes with that change had 31,000 calls, among them 880 such uploads and 890 renewals,
and none of them failed for it.

## Thousands of devices

`kcoap-load devices` ran 10,000 clients against one server, for six minutes over UDP and five over TCP, longer than
EXCHANGE_LIFETIME. Each device has a socket and an OSCORE context of its own, sends a request every 30 seconds and
observes a resource that changes every 10 seconds: 333 requests and 1,000 notifications a second. The server had the
defaults, except for 10,000 observers per resource, 20,000 `maxExchanges`, and `receiveBufferSize = 4_000_000` over UDP
or `maxConnections = 11_000` over TCP.

| | UDP | TCP |
|---|---|---|
| Heap in use after a collection | 99 MB | 213 MB |
| of which the idle server with 10,000 contexts | 26 MB | 26 MB |
| Threads | 48 | 94 |
| File descriptors | 64 | 10,062 |
| CPU of the server, in percent of one hardware thread | 22 to 46 | 39 to 84 |
| Requests answered, median and p99 latency | 134,921 in 0.5 ms and 52 ms | 96,140 in 1.3 ms and 180 ms |
| Requests refused | 1 (5.03, while the devices started) | 505 (5.03, at `maxConcurrentRequests`) |

`-Xmx512m` is ample for either. Most defaults are made for such a server; these are the ones to look at:

| What | Default | Set it when |
|---|---|---|
| `CoapEndpointConfig.maxDeduplicationEntries` | 50,000 | see below |
| `CoapEndpointConfig.maxReservedMessageIds` | 262,144 | notifications and separate responses per second × 247 s come near it. 1,000 a second hold 250,000 |
| `CoapEndpointConfig.maxExchanges` | 16,384 | more Confirmable notifications than that may wait for their ACK at once |
| `CoapEndpointConfig.maxConcurrentRequests` | 256 | requests per second × the longest pause (a slow handler, a burst of notifications, a collection) come near it. 1,024 is a good value for 10,000 devices; beyond it a client gets 5.03 with Max-Age |
| `CoapServerConfig.maxObserversPerResource` | 1,000 | more devices than that observe one resource. The others get a plain response |
| `CoapServerConfig.maxObservers` | 10,000 | there are more observations in all |
| `CoapServerConfig.confirmableNotificationInterval` | 24 h | devices vanish without a word. Only a Confirmable notification shows that one is gone (RFC 7641 §4.5), so by default the observers of a resource that never changes stay for a day |
| `InMemoryContextRepository(maxEstablishedContexts)` | 20,000 | more peers than that use EDHOC; the one unused longest is evicted |
| `EdhocServer(maxPendingSessions)` | 64 | more devices than that run EDHOC at the same moment, after a restart of the server for example. The others get an EDHOC error and have to try again |
| `ReliableTransportConfig.maxConnections` | 900 | more devices than that connect over TCP, TLS or WebSocket; the run above had 11,000. Give the process as many descriptors and a hundred more (`LimitNOFILE=` of systemd, `ulimit -n`). On native targets the default is about all there is: ktor's selector [ends at descriptor 1024](platforms.md#udp-and-tcp-sockets-per-target) |
| `ReliableTransportConfig.maxPendingConnections` | 128 | many devices connect at the same moment, after a restart for example. Those beyond it are closed and have to try again |
| `ReliableTransportConfig.acceptedIdleTimeout` | 10 min | a device is silent for longer and shall keep its connection |
| `KtorUdpTransport.bind(receiveBufferSize)` | the system's, 208 KB on Linux | many devices send at the same moment, as they do when a notification goes to all of them and each acknowledges it |

An endpoint reports each bound it reaches as `EndpointEvent.LimitReached`; `CoapEndpoint.stats()` and `CoapServer.stats()`
say how full the others are.

### Deduplication

Every request is remembered so that a copy of it gets the same answer (RFC 7252 §4.5). When all places are taken, the
oldest entry that may be forgotten makes room. Those that may not be forgotten take three quarters of the places at
most, so this many requests a second fit:

| Requests | An entry must be kept for | With the default | Entries for 333 a second |
|---|---|---|---|
| GET, PUT, DELETE, FETCH, iPATCH without OSCORE | the time until the answer | not limited by this | the default |
| any method with OSCORE | MAX_TRANSMIT_SPAN, 45 s | 830 a second | the default, 15,000 of its 37,500 places |
| POST and PATCH without OSCORE, over DTLS too | EXCHANGE_LIFETIME, 247 s | 150 a second | 110,000 |

Beyond that a new request is dropped without an answer, and `LimitReached` says `DEDUPLICATION_ENTRIES`. An entry
takes about 300 bytes and the response it repeats. The first run with 10,000 devices found that a protected request was
kept for 247 s too: after 76 seconds the places were taken, and the server answered nobody any more.
A forward proxy is one peer for all the devices behind it, so it needs `maxDeduplicationEntriesPerPeer` (10,000) and
`maxReservedMessageIdsPerPeer` (65,536) as well.

A client remembers what its servers send, too, `maxDeduplicationEntriesPerPeer` messages of each. A Non-confirmable
response makes room at once, a Confirmable one 45 seconds after its ACK, so 220 Confirmable notifications a second from
one server fit. The benchmark of notifications found that neither did before: a client that had 10,000 messages of one
server dropped all others from it, until the oldest was 145 seconds old, or 247 if it was Confirmable.

### The receive buffer

Linux gives a UDP socket 212,992 bytes, which hold about 270 small datagrams, since each counts with its overhead. When
10,000 devices acknowledge a notification at the same moment, the rest is lost before kcoap sees it, and the devices
and the server send again two to three seconds later. With the default the kernel dropped 40,000 datagrams in two
minutes, with `receiveBufferSize = 4_000_000` none in six. The system caps the size, on Linux at `net.core.rmem_max`:

```bash
sysctl net.core.rmem_max              # raise it with -w, and in /etc/sysctl.d to keep it
nstat -az UdpRcvbufErrors             # what every UDP socket of the system has lost since it started
```

### Many clients in one process

A gateway or a test with many clients gives all its transports the same ktor `SelectorManager` (`selector =`).
Otherwise each creates one, which takes a thread. ktor keeps a direct buffer of 64 KB for every UDP socket that waits
for a datagram, outside the heap: 10,000 of them need `-XX:MaxDirectMemorySize=1g`. ktor's CIO client, which the
WebSocket connector uses, opens 100 connections to one host (`endpoint.maxConnectionsPerRoute`), and further ones wait.
