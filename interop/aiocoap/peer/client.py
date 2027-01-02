"""An aiocoap client for kcoap's interop tests.

client.py [--credentials FILE] [--keep-context] [--grease LENGTH] [--timeout SECONDS] [--ack-timeout SECONDS] BASE
          STEP...

It runs the steps one after the other, all from one endpoint, against the server BASE (such as coap://127.0.0.1:5683),
and prints one line for each:

  GET PATH            result CODE HEX       the response code and its payload
  PUT PATH TEXT       result CODE HEX       TEXT may be @N for N bytes of the alphabet, which goes block-wise
  POST PATH TEXT      result CODE HEX
  NON PATH            result CODE HEX       a GET in a Non-confirmable message
  OBSERVE PATH N      result CODE HEX,...   the first response and N notifications, then it deregisters

or "error TYPE: MESSAGE" for a step that got no response. Everything else goes to standard error.

--credentials names a file in aiocoap's credentials format, in CBOR or its diagnostic notation, for OSCORE or for EDHOC.
aiocoap 0.4.18 runs EDHOC again for every request, since TransportOSCORE keeps the context it made under another
object than the one it looks in; only the blocks of one body share a context. --keep-context keeps the first context for
the steps that follow, as aiocoap means to. --grease puts an EAD item of LENGTH bytes that means nothing into every
EDHOC message, which has none otherwise (grease.py). --ack-timeout sets ACK_TIMEOUT (RFC 7252, Section 4.8), for a path
that loses messages: 2 s when it is not given.
"""

import argparse
import asyncio
import logging
import sys
from pathlib import Path

import aiocoap
from aiocoap.edhoc import EdhocCredentials, load_cbor_or_edn
from aiocoap.numbers.constants import TransportTuning
from grease import grease_every_message


def keep_contexts():
    """Makes every EdhocCredentials run EDHOC once and hand out that context from then on."""
    establish = EdhocCredentials.establish_context
    contexts = {}

    async def once(self, **arguments):
        if self not in contexts:
            contexts[self] = asyncio.ensure_future(establish(self, **arguments))
        return await contexts[self]

    EdhocCredentials.establish_context = once


def body(text):
    if text.startswith("@"):
        return bytes(ord("a") + i % 26 for i in range(int(text[1:])))
    return text.encode()


async def run(context, base, step):
    method, path, *rest = step.split(" ", 2)
    uri = f"{base}/{path}"
    if method == "OBSERVE":
        request = context.request(aiocoap.Message(code=aiocoap.GET, uri=uri, observe=0))
        responses = [await request.response]
        if int(rest[0]):
            async for notification in request.observation:
                responses.append(notification)
                if len(responses) > int(rest[0]):
                    break
            request.observation.cancel()
            await asyncio.sleep(0.2)  # aiocoap deregisters in the background
        return f"{responses[0].code.dotted} {','.join(r.payload.hex() for r in responses)}"
    message = aiocoap.Message(code=aiocoap.GET if method == "NON" else getattr(aiocoap, method), uri=uri)
    if method == "NON":
        message.transport_tuning = aiocoap.Unreliable
    if rest:
        message.payload = body(rest[0])
        message.opt.content_format = 0
    response = await context.request(message).response
    return f"{response.code.dotted} {response.payload.hex()}"


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--credentials")
    parser.add_argument("--keep-context", action="store_true")
    parser.add_argument("--grease", type=int)
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--ack-timeout", type=float, default=TransportTuning.ACK_TIMEOUT)
    parser.add_argument("base")
    parser.add_argument("steps", nargs="+")
    arguments = parser.parse_args()
    logging.basicConfig(level=logging.DEBUG, stream=sys.stderr)
    TransportTuning.ACK_TIMEOUT = arguments.ack_timeout
    grease_every_message(arguments.grease)
    if arguments.keep_context:
        keep_contexts()

    context = await aiocoap.Context.create_client_context()
    if arguments.credentials:
        context.client_credentials.load_from_dict(load_cbor_or_edn(Path(arguments.credentials)))
    for step in arguments.steps:
        try:
            line = "result " + await asyncio.wait_for(run(context, arguments.base, step), arguments.timeout)
        except Exception as e:
            line = f"error {type(e).__name__}: {e}"
        print(line, flush=True)
    await context.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
