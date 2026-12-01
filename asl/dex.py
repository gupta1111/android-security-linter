"""Minimal DEX reader: extracts the string table (class names, method names, string constants)."""
from __future__ import annotations

import struct
from typing import List


class DexError(ValueError):
    """The data is not a readable DEX file."""


def dex_strings(data: bytes) -> List[str]:
    if len(data) < 0x70 or not data.startswith(b"dex\n"):
        raise DexError("not a DEX file")
    size, off = struct.unpack_from("<II", data, 0x38)
    if size > 3_000_000 or off + 4 * size > len(data):
        raise DexError("corrupt string table")

    out: List[str] = []
    for str_off in struct.unpack_from(f"<{size}I", data, off):
        try:
            p = str_off
            shift = 0
            while True:  # skip the ULEB128 length prefix
                b = data[p]
                p += 1
                if not b & 0x80 or shift > 28:
                    break
                shift += 7
            end = data.find(b"\x00", p)
            if end < 0:
                end = len(data)
            out.append(data[p:end].decode("utf-8", "replace"))
        except IndexError:
            continue
    return out
