"""An aiocoap server for kcoap's interop tests.

server.py --port PORT [--credentials FILE] [--protected] [--grease LENGTH] [--ack-timeout SECONDS]

It serves on 127.0.0.1, UDP and TCP:

  hello    GET: "hello from aiocoap"
  whoami   GET: the names of the credentials that aiocoap authenticated the client by, one per line
  big      GET: BIG, 3000 bytes, which goes block-wise
  store    PUT and GET a body
  tally    POST: how many POSTs there were, so a request that ran twice shows
  counter  GET: "count N", and an observation of it with a new N every 0.3 s
  separate GET: "late", after 0.4 s, so with an empty ACK first

--credentials names a file in aiocoap's credentials format, in CBOR or its diagnostic notation: an EDHOC identity for
"coap://127.0.0.1:PORT/*" and the clients it knows, or OSCORE contexts. With it the server takes OSCORE requests, and
EDHOC at /.well-known/edhoc. --protected makes every resource refuse a request that came without OSCORE. --grease puts
an EAD item of LENGTH bytes that means nothing into every EDHOC message, which has none otherwise (grease.py).
--ack-timeout sets ACK_TIMEOUT (RFC 7252, Section 4.8), for a path that loses messages: 2 s when it is not given.
"""

import argparse
import asyncio
import logging
from pathlib import Path

import aiocoap
from aiocoap import error, resource
from aiocoap.edhoc import load_cbor_or_edn
from aiocoap.numbers.constants import TransportTuning
from aiocoap.oscore_sitewrapper import OscoreSiteWrapper
from aiocoap.transports.oscore import OSCOREAddress
from grease import grease_every_message

BIG = bytes(ord("a") + i % 26 for i in range(3000))


class Text(resource.Resource):
    def __init__(self, text, seconds=0):
        super().__init__()
        self.text = text
        self.seconds = seconds

    async def render_get(self, request):
        await asyncio.sleep(self.seconds)
        return aiocoap.Message(payload=self.text, content_format=0)


class WhoAmI(resource.Resource):
    async def render_get(self, request):
        return aiocoap.Message(payload="\n".join(request.remote.authenticated_claims).encode(), content_format=0)


class Store(resource.Resource):
    body = b""

    async def render_put(self, request):
        self.body = request.payload
        return aiocoap.Message(code=aiocoap.CHANGED)

    async def render_get(self, request):
        return aiocoap.Message(payload=self.body)


class Tally(resource.Resource):
    count = 0

    async def render_post(self, request):
        self.count += 1
        return aiocoap.Message(code=aiocoap.CHANGED, payload=b"%d" % self.count)


class Counter(resource.ObservableResource):
    count = 0

    async def count_up(self):
        while True:
            await asyncio.sleep(0.3)
            self.count += 1
            self.updated_state()

    async def render_get(self, request):
        return aiocoap.Message(payload=b"count %d" % self.count, content_format=0)


class ProtectedOnly(resource.Site):
    """A site that answers 4.01 to whatever did not come through OSCORE."""

    async def render_to_pipe(self, pipe):
        if not isinstance(pipe.request.remote, OSCOREAddress):
            raise error.Unauthorized("use OSCORE")
        return await super().render_to_pipe(pipe)


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=5683)
    parser.add_argument("--credentials")
    parser.add_argument("--protected", action="store_true")
    parser.add_argument("--grease", type=int)
    parser.add_argument("--ack-timeout", type=float, default=TransportTuning.ACK_TIMEOUT)
    arguments = parser.parse_args()
    TransportTuning.ACK_TIMEOUT = arguments.ack_timeout
    grease_every_message(arguments.grease)
    logging.basicConfig(level=logging.INFO)
    logging.getLogger("coap-server").setLevel(logging.DEBUG)

    site = ProtectedOnly() if arguments.protected else resource.Site()
    counter = Counter()
    site.add_resource([".well-known", "core"], resource.WKCResource(site.get_resources_as_linkheader))
    site.add_resource(["hello"], Text(b"hello from aiocoap"))
    site.add_resource(["whoami"], WhoAmI())
    site.add_resource(["big"], Text(BIG))
    site.add_resource(["store"], Store())
    site.add_resource(["tally"], Tally())
    site.add_resource(["counter"], counter)
    site.add_resource(["separate"], Text(b"late", seconds=0.4))

    context = await aiocoap.Context.create_server_context(site, bind=("127.0.0.1", arguments.port))
    if arguments.credentials:
        context.server_credentials.load_from_dict(load_cbor_or_edn(Path(arguments.credentials)))
        context.serversite = OscoreSiteWrapper(site, context.server_credentials)
    counting = asyncio.create_task(counter.count_up())
    print("ready", flush=True)
    await counting


if __name__ == "__main__":
    asyncio.run(main())
