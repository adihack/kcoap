# 0032. Bodies in pieces: a source that is read anywhere, and a flow that sets the pace

Date: 2027-01-02. Status: accepted. Roadmap item E6. Builds on the block engines of
[0006](0006-q-block.md) and the error model of [0011](0011-error-model.md).

## Context

A body was one `ByteArray` in the whole API, with a limit of 1 MiB for what is received. That is right for nearly all of
CoAP. It is not for a firmware image: a server that sends one of 8 MiB to a hundred devices should hold it once or not at
all, and a device that receives it may not have the memory. An application could only cut the file into resources of its
own, and so build a second Block-wise transfer above the first.

Sending and receiving are not alike. A block that goes out may be needed again, when it got lost or the peer starts over
with smaller blocks, and each peer is at another place. What comes in is needed once, in order, and must not come faster
than it is used.

## Decision

- **What is sent is a `BodySource`**, with a `size` and `read(offset, length)`, and not a `Flow` or a stream. Lost blocks
  are read again instead of kept, so nothing is held for a peer but the blocks on their way, and one source serves all of
  them. What cannot be read at any place, such as data that is still being made, goes to a file first.
- **What is received is a `Flow<ByteArray>`** that goes by once. The collector sets the pace: the next block is asked for, or
  the last one answered, when it comes back for more.
- **New functions beside the old ones**: `request`, `put` and `post` with a source, `download`, `CoapResponse.content` with
  a source, `putStreamed` and `postStreamed`, `CoapResource.handleStreamed`. A body in pieces is never a `CoapRequest` or
  a `CoapResponse` that has to be read before something else may happen, and nobody gets one without having asked.
- **The handler starts with the first block**, and so may see a body that never ends. RFC 7959 §2.5 wants an upload to take
  effect as a whole. With a `ByteArray` the server guarantees that, and here the application has to. The flow fails when
  the client is gone, and a success that the handler returns early waits for the last block.
- **The application names the ETag** of a response with a source. The server would have to read all of it to make one, and
  the ETag is what lets a client go on when the server has dropped the response meanwhile.
- **A limit for each resource** (`maxSize`) instead of `maxRequestBodySize`, which is about memory. A download has none,
  since only the application knows how much it can store.
- **With Q-Block the limits for memory become the window**: how many bytes may wait for the application or for a missing
  block before them. A Non-confirmable block beyond it is dropped and asked for again, as if it was lost, which RFC 9177
  has the means for. Datagrams know no other way to hold a sender back.
- **Over TCP and WebSockets what is taken in pieces comes with Block1 and Block2**, also where Q-Block is on. There Q-Block
  sends the whole body at once (RFC 9177 Appendix B), and nothing could hold it back without stopping the connection for
  all other requests. A server answers such an upload with 4.02, on which the client turns to Block1.
- **An answer before the last block ends the upload.** An error goes out at once and again with each later set of blocks,
  since it may get lost as well. The blocks that the handler no longer wants make room for the rest.
- **A collector that is cancelled loses nothing.** Collecting again goes on behind the last piece that the collector got,
  so a timeout around `collect` is a fair way to wait.
- **The first block of a Non-confirmable Q-Block2 download waits** when the request went out more than once, until no
  second response can follow. A server that is slow to answer responds to each copy, each time with an ETag of its own,
  and a piece that the application has cannot be taken back.

Not chosen: kotlinx-io's `RawSource` and `RawSink` in the API. They block a thread, and would make a library that is still
changing part of kcoap's API. An adapter to them is a few lines.

## Consequences

- A retransmitted or repeated block costs another read. A source on a slow medium should keep what it read last.
- A client that sends a source over TCP or WebSockets with Q-Block on has queued all of it before it can read an error.
- A source can fail in the middle. The server then answers that block with 5.00, and a client's request fails with the
  exception as its cause.
- A download in Block2 blocks goes on after a failure, because the server's ETag names the body. With Q-Block2 it does not
  once the server has dropped the body: each transmission has an ETag of its own (RFC 9177 §4.4).
- Notifications stay in memory. A resource whose state is a large file says in a notification that there is a new one, and
  the client downloads it.
- The response cache keeps nothing of a download, and a proxy of kcoap's still fetches whole bodies
  ([0026](0026-forward-proxy.md)).
