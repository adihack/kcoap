"""Extract the example messages of RFC 7252, 7641, 7959 and 8323 into Kotlin test sources.

- RFC 7252 Appendix A, RFC 7641 Appendix A and RFC 7959 §3.4 draw a message flow with the fields of each message beside
  it ("Token: 0x20"). Each message becomes a `MessageExample`: its fields, and its bytes, which this script puts
  together by itself so that they do not come from the code they test. Where the RFC says more, that is checked here:
  the sizes and the header it gives in RFC 7252, and the first four bytes in the others.
- RFC 8323 gives three messages byte by byte (Figures 5, 11 and 12) and the content of WebSocket frames (Figures 17
  and 18).
- RFC 7252 Appendix B pairs options with the URI they stand for: a `UriExample` each.
- RFC 7959 §3.1 to §3.3 show only what matters to a block-wise transfer. A figure becomes a `BlockwiseExample` with one
  line per message, such as `GET 2:1/0/128` and `2.05 2:1/1/128`. Figures 5 and 6 are Figure 4 with a lost message,
  which the block-wise layer does not see, and are left out.

A payload that the RFC gives as a size only ("[128 bytes]") consists of the bytes 00, 01, 02 and so on.

Usage: python3 -I gen_coap_vectors.py <dir-with-rfc-txt> <message-examples.kt> <blockwise-examples.kt>
"""
import re
import sys
from pathlib import Path

src, messages_kt, blockwise_kt = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])

OPTIONS = {"Uri-Host": 3, "ETag": 4, "Observe": 6, "Uri-Path": 11, "Max-Age": 14, "Uri-Query": 15, "Block2": 23,
           "Block1": 27, "Proxy-Uri": 35}
METHODS = {"GET": 0x01, "POST": 0x02, "PUT": 0x03}
TYPES = ["CON", "NON", "ACK", "RST"]
FIELD = re.compile(r"\b(Header|Token|Payload|" + "|".join(OPTIONS) + r"): +(.*?)\s*\|?\s*$")
FIGURE = re.compile(r"^\s+Figure (\d+): ")

# RFC 7641 Figure 7 prints this header with nine digits, so nobody can tell which one it means.
UNREADABLE = "2.05 0x514505fc0"


def lines_between(rfc: int, start: str, end: str) -> list[str]:
    """The lines of a section without page footers and headers."""
    lines, inside = [], False
    for line in (src / f"rfc{rfc}.txt").read_text().splitlines():
        if re.match(start, line):
            inside, lines = True, []  # the table of contents names it first
        elif inside and re.match(end, line):
            break
        elif inside and not ("\f" in line or re.match(r"^RFC \d+ ", line) or re.search(r"\[Page \d+\]$", line)):
            lines.append(line)
    assert lines, (rfc, start)
    return lines


def code_of(text: str) -> int:
    if text in METHODS:
        return METHODS[text]
    major, detail = text.split(".")
    return int(major) << 5 | int(detail)


def uint(value: int) -> bytes:
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def block(text: str) -> int:
    number, more, size = (int(part) for part in text.split("/"))
    exponent = size.bit_length() - 5
    assert more in (0, 1) and size == 1 << exponent + 4, text
    return number << 4 | more << 3 | exponent


def option(name: str, text: str) -> tuple[int, bytes]:
    text = text.strip('"')
    if name == "Observe":
        value = b"" if text == "(empty)" else uint(int(text.replace(" (register)", "")))
    elif name == "Max-Age":
        value = uint(int(text))
    elif name == "ETag":
        value = bytes.fromhex(text.removeprefix("0x"))
    elif name.startswith("Block"):
        value = uint(block(text))
    else:
        value = text.encode()
    return OPTIONS[name], value


def payload_of(text: str) -> bytes:
    size = re.fullmatch(r"\[(\d+) bytes\]", text)
    return bytes(i % 256 for i in range(int(size.group(1)))) if size else text.strip('"').encode()


def extended(value: int) -> tuple[int, bytes]:
    if value < 13:
        return value, b""
    if value < 269:
        return 13, bytes([value - 13])
    return 14, (value - 269).to_bytes(2, "big")


def body(options: list[tuple[int, bytes]], payload: bytes) -> bytes:
    """RFC 7252 §3.1: the options in the order of their numbers, each as the difference to the one before."""
    out, previous = b"", 0
    for number, value in sorted(options, key=lambda each: each[0]):
        delta, more_delta = extended(number - previous)
        length, more_length = extended(len(value))
        out += bytes([delta << 4 | length]) + more_delta + more_length + value
        previous = number
    return out + (b"\xff" + payload if payload else b"")


class Message:
    def __init__(self, header: str):
        self.header, self.token, self.options, self.payload, self.size = header, b"", [], b"", None
        written = re.fullmatch(r"(?:(\S+) )?0x([0-9a-f]{8})", header)
        named = re.fullmatch(r"(?:(\S+) )?(?:[A-Z][A-Za-z ]+ )?\(T=(\w+), Code=(\d\.\d\d), MID=0x([0-9a-f]{4})\)", header)
        self.first = bytes.fromhex(written.group(2)) if written else None
        if written:
            assert self.first[0] >> 6 == 1, header
            self.type, self.code, self.mid = self.first[0] >> 4 & 3, self.first[1], int.from_bytes(self.first[2:], "big")
            name = written.group(1)
        else:
            self.type, self.code, self.mid = TYPES.index(named.group(2)), code_of(named.group(3)), int(named.group(4), 16)
            name = named.group(1)
        assert self.code == (code_of(name) if name else 0), header

    def add(self, name: str, text: str):
        if name == "Token":
            self.token = bytes.fromhex(text.removeprefix("0x"))
        elif name == "Payload":
            self.payload = payload_of(text)
        else:
            self.options.append(option(name, text))

    def encode(self) -> bytes:
        header = bytes([0x40 | self.type << 4 | len(self.token), self.code]) + self.mid.to_bytes(2, "big")
        assert self.first in (None, header), (self.header, header.hex())
        return header + self.token + body(self.options, self.payload)


def flows(rfc: int, start: str, end: str) -> list[tuple[int, Message]]:
    found, pending = [], []
    for line in lines_between(rfc, start, end):
        field, figure = FIELD.search(line), FIGURE.match(line)
        if figure:
            found += [(int(figure.group(1)), message) for message in pending if message is not None]
            pending = []
        elif field and field.group(1) == "Header":
            pending.append(None if field.group(2) == UNREADABLE else Message(field.group(2)))
        elif field and pending and pending[-1] is not None:
            pending[-1].add(*field.groups())
    assert not pending, (rfc, pending)
    return found


def example(name: str, framing: str, encoded: bytes, kind: str | None, mid: int | None, code: int, token: bytes, options,
            payload: bytes) -> str:
    listed = ", ".join(f'{number} to "{value.hex()}"' for number, value in sorted(options, key=lambda each: each[0]))
    fields = [f'"{name}"', f"Framing.{framing}", f'"{encoded.hex()}"', f"CoapMessageType.{kind}" if kind else "null",
              f"0x{mid:04x}" if mid is not None else "null", f"CoapCode.of({code >> 5}, {code & 31})", f'"{token.hex()}"',
              f"listOf({listed})" if listed else "emptyList()", f'"{payload.hex()}"']
    return f"    MessageExample({', '.join(fields)}),"


# ---------------------------------------------------------------- the message flows
examples, sizes = [], {}
for rfc, start, end in ((7252, r"^Appendix A\.  Examples", r"^Appendix B\."), (7959, r"^3\.4\.  Combining", r"^4\.  "),
                        (7641, r"^Appendix A\.  Examples", r"^Acknowledgements")):
    count: dict[int, int] = {}
    for figure, message in flows(rfc, start, end):
        count[figure] = count.get(figure, 0) + 1
        encoded = message.encode()
        sizes[rfc, figure, count[figure]] = len(encoded)
        examples.append(example(f"RFC {rfc} Figure {figure}, message {count[figure]}", "UDP", encoded, TYPES[message.type],
                                message.mid, message.code, message.token, message.options, message.payload))
# "This request is a total of 16 bytes long", the response "is 11 bytes long", "increasing the sizes to 17 and 12 bytes".
assert [sizes[7252, 16, 1], sizes[7252, 16, 2], sizes[7252, 17, 1], sizes[7252, 17, 2]] == [16, 11, 17, 12], sizes
assert len(examples) == 25 + 16 + 25, len(examples)

# ---------------------------------------------------------------- RFC 8323, byte by byte
text = "\n".join(lines_between(8323, r"^3\.2\.  Message Format", r"^6\.  Block-Wise"))
for figure in (5, 11, 12):
    drawn = text[:re.search(rf"\n\s+Figure {figure}: ", text).start()].rsplit("+-+\n", 2)[-2]
    encoded = bytes(int(byte, 16) for byte in re.findall(r"0x([0-9a-f]{2})", drawn))
    assert len(encoded) == 3 and encoded[0] == 1, (figure, drawn)
    examples.append(example(f"RFC 8323 Figure {figure}", "TCP", encoded, None, None, encoded[1], encoded[2:], [], b""))

# ---------------------------------------------------------------- RFC 8323 Appendix A, the content of WebSocket frames
frames, frame = [], None
for line in lines_between(8323, r"^Appendix A\.  Examples of CoAP over WebSockets", r"^Acknowledgments"):
    figure, cell, field = FIGURE.match(line), re.search(r"\|\s+\| (GET|2\.05 Content) +\|$", line), FIELD.search(line)
    if figure:
        for number, (code, fields) in enumerate(frames, 1):
            token = bytes.fromhex(fields[0][1].removeprefix("0x"))
            options = [option(*each) for each in fields if each[0] in OPTIONS]
            payload = b"".join(payload_of(value) for name, value in fields if name == "Payload")
            encoded = bytes([len(token), code]) + token + body(options, payload)
            examples.append(example(f"RFC 8323 Figure {figure.group(1)}, frame {number}", "WEB_SOCKET", encoded, None, None, code,
                                    token, options, payload))
        frames, frame = [], None
    elif "Binary frame" in line or "CoAP message (" in line:
        frame = "Binary frame" in line  # the others are the proxy's own request over UDP
    elif cell and frame:
        frames.append((code_of(cell.group(1).split()[0]), []))
    elif field and frame:
        frames[-1][1].append(field.groups())
assert len(examples) == 66 + 3 + 4, len(examples)

# ---------------------------------------------------------------- RFC 7252 Appendix B
uris = []
flat = "\n".join(lines_between(7252, r"^Appendix B\.  URI Examples", r"^Authors' Addresses"))
for each in flat.split("o  Input:")[1:]:
    given, result = each.split("Output:")
    host = re.search(r"Destination IP Address = (\S+)", given).group(1).strip("[]")
    port = int(re.search(r"Destination UDP Port = (\d+)", given).group(1))
    options = [(OPTIONS[name], value.encode()) for name, value in re.findall(r'(Uri-\w+) = "(.*)"', given)]
    in_hex = re.search(r"([0-9A-F]{8,}) hexadecimal", given)
    if in_hex:
        options.append((OPTIONS["Uri-Path"], bytes.fromhex(in_hex.group(1))))
    assert len(options) == given.count("Uri-"), given
    uri = "".join(result.split("(The line break")[0].split())
    listed = ", ".join(f'{number} to "{value.hex()}"' for number, value in options)
    uris.append(f'    UriExample("{uri}", "{host}", {port}, {f"listOf({listed})" if listed else "emptyList()"}),')
assert len(uris) == 5, len(uris)

# ---------------------------------------------------------------- RFC 7959 §3.1 to §3.3
flows_kt, steps, path = [], [], None
STEP = re.compile(r"(?:CON|ACK) \[MID=\d+\], ([A-Z]+, /\w+|\d\.\d\d [A-Z][a-z]+)((?:, \d:\d+/\d/\d+)*)")
for line in lines_between(7959, r"^3\.1\.  Block2 Examples", r"^3\.4\."):
    figure, step = re.match(r"^\s+Figure (\d+): (.*)$", line), STEP.search(line)
    if figure:
        number, title = int(figure.group(1)), figure.group(2).rstrip(",")  # Figure 11 goes on in the next line
        if number not in (5, 6):
            listed = ", ".join(f'"{each}"' for each in steps)
            flows_kt.append(f'    BlockwiseExample({number}, "{title}", "{path}", listOf({listed})),')
        steps = []
    elif step:
        name, blocks = step.groups()
        if ", " in name:
            name, path = name.split(", ")
        # The figures write the two options of one message in either order.
        steps.append(" ".join([name.split()[0], *sorted(blocks.replace(",", "").split())]))
    elif re.search(r"[:|] +\.\.\. +[:|]", line):
        steps.append("...")
assert len(flows_kt) == 8, len(flows_kt)

HEAD = "// Generated from the text of {} by tools/gen_coap_vectors.py. Do not edit by hand.\npackage {}\n"
messages_kt.write_text(HEAD.format("RFC 7252, 7641, 7959 and 8323", "dev.kcoap.coap.vectors") + """
import dev.kcoap.coap.CoapCode
import dev.kcoap.coap.CoapMessageType

internal enum class Framing { UDP, TCP, WEB_SOCKET }

/** A message an RFC gives as an example: its bytes and its fields. Option values, tokens and payloads are hex. */
internal class MessageExample(
    val name: String,
    val framing: Framing,
    val encoded: String,
    val type: CoapMessageType?,
    val messageId: Int?,
    val code: CoapCode,
    val token: String,
    val options: List<Pair<Int, String>>,
    val payload: String,
)

/** RFC 7252 Appendix A, RFC 7959 §3.4, RFC 7641 Appendix A, RFC 8323 §3.2, §5.7 and Appendix A. */
internal val MESSAGE_EXAMPLES: List<MessageExample> = listOf(
""" + "\n".join(examples) + """
)

/** A URI, and the destination and options (values in hex) that stand for it. */
internal class UriExample(val uri: String, val host: String, val port: Int, val options: List<Pair<Int, String>>)

/** RFC 7252 Appendix B. */
internal val URI_EXAMPLES: List<UriExample> = listOf(
""" + "\n".join(uris) + "\n)\n")
blockwise_kt.write_text(HEAD.format("RFC 7959", "dev.kcoap.coap.vectors") + """
/**
 * A figure of RFC 7959 §3 with a line for each message: its method or response code and its block options as the RFC
 * writes them, Block1 first. `...` stands for messages the figure leaves out.
 */
internal class BlockwiseExample(val figure: Int, val title: String, val path: String, val steps: List<String>)

/** RFC 7959 §3.1 to §3.3, without Figures 5 and 6: Figure 4 with a lost message. */
internal val BLOCKWISE_EXAMPLES: List<BlockwiseExample> = listOf(
""" + "\n".join(flows_kt) + "\n)\n")
