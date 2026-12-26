"""Convert a Cowrie TTY recording to asciinema v2 (.cast) text."""
import codecs
import json
import struct

HEADER = struct.Struct("<iLiiLL")  # op, tty, length, direction, seconds, microseconds
OP_WRITE, OUTPUT = 3, 2


def to_cast(data, width=100, height=30):
    lines = [json.dumps({"version": 2, "width": width, "height": height})]
    decode = codecs.getincrementaldecoder("utf-8")("replace").decode
    position, start = 0, None
    while position + HEADER.size <= len(data):
        op, _tty, length, direction, sec, usec = HEADER.unpack_from(data, position)
        position += HEADER.size
        if length < 0 or position + length > len(data):
            break  # damaged or unfinished recording
        chunk = data[position:position + length]
        position += length
        if op != OP_WRITE or direction != OUTPUT:
            continue
        now = sec + usec / 1_000_000
        start = now if start is None else start
        text = decode(chunk).replace("\r\n", "\n").replace("\n", "\r\n")
        lines.append(json.dumps([round(max(now - start, 0), 6), "o", text]))
    return "\n".join(lines) + "\n"
