"""Decoder for Android binary XML (AXML): the format of a compiled AndroidManifest.xml
and of res/xml/*.xml inside an APK.  Pure Python, no dependencies.

`decode_axml()` returns ordinary XML text so the existing manifest and network-config
checks can run on it unchanged.
"""
from __future__ import annotations

import re
import struct
from typing import Dict, List, Tuple
from xml.sax.saxutils import quoteattr

RES_STRING_POOL = 0x0001
RES_XML = 0x0003
RES_XML_START_NS = 0x0100
RES_XML_END_NS = 0x0101
RES_XML_START_EL = 0x0102
RES_XML_END_EL = 0x0103

T_REFERENCE = 0x01
T_STRING = 0x03
T_INT_DEC = 0x10
T_INT_HEX = 0x11
T_BOOLEAN = 0x12

NONE = 0xFFFFFFFF
UTF8_FLAG = 0x100

_PROTECTION = {0: "normal", 1: "dangerous", 2: "signature", 3: "signatureOrSystem"}
_BAD_XML_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


class AxmlError(ValueError):
    """The data is not valid binary XML."""


def is_binary_xml(data: bytes) -> bool:
    return len(data) >= 8 and data[0:2] == b"\x03\x00"


def _read_pool(data: bytes, off: int) -> List[str]:
    _type, header_size, _size = struct.unpack_from("<HHI", data, off)
    count, _styles, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, off + 8)
    utf8 = bool(flags & UTF8_FLAG)
    offsets = struct.unpack_from(f"<{count}I", data, off + header_size)
    base = off + strings_start
    out: List[str] = []
    for o in offsets:
        p = base + o
        if utf8:
            n = data[p]
            p += 1
            if n & 0x80:
                p += 1  # two-byte character length, not needed
            blen = data[p]
            p += 1
            if blen & 0x80:
                blen = ((blen & 0x7F) << 8) | data[p]
                p += 1
            out.append(data[p:p + blen].decode("utf-8", "replace"))
        else:
            n = struct.unpack_from("<H", data, p)[0]
            p += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | struct.unpack_from("<H", data, p)[0]
                p += 2
            out.append(data[p:p + n * 2].decode("utf-16-le", "replace"))
    return out


def _value(a_type: int, a_data: int, a_raw: int, strings: List[str], name: str) -> str:
    if a_raw != NONE and a_raw < len(strings):
        return strings[a_raw]
    if a_type == T_STRING:
        return strings[a_data] if a_data < len(strings) else ""
    if a_type == T_BOOLEAN:
        return "true" if a_data != 0 else "false"
    if a_type in (T_INT_DEC, T_INT_HEX):
        if name == "protectionLevel":
            return _PROTECTION.get(a_data & 0xF, "normal")
        if a_type == T_INT_DEC:
            return str(a_data - (1 << 32) if a_data & 0x80000000 else a_data)
        return "0x%x" % a_data
    if a_type == T_REFERENCE:
        return "@0x%08x" % a_data
    return str(a_data)


def _decode(data: bytes) -> str:
    if not is_binary_xml(data):
        raise AxmlError("not binary XML")
    _t, header_size, total = struct.unpack_from("<HHI", data, 0)
    end = min(total, len(data)) if total else len(data)
    pos = header_size

    strings: List[str] = []
    prefixes: Dict[str, str] = {}
    pending: List[Tuple[str, str]] = []
    stack: List[str] = []
    out: List[str] = []

    def s(i: int) -> str:
        return strings[i] if 0 <= i < len(strings) else ""

    while pos + 8 <= end:
        ctype, _hs, csize = struct.unpack_from("<HHI", data, pos)
        if csize < 8 or pos + csize > len(data):
            raise AxmlError("corrupt chunk size")

        if ctype == RES_STRING_POOL:
            strings = _read_pool(data, pos)
        elif ctype == RES_XML_START_NS:
            prefix, uri = struct.unpack_from("<II", data, pos + 16)
            prefixes[s(uri)] = s(prefix)
            pending.append((s(prefix), s(uri)))
        elif ctype == RES_XML_START_EL:
            _ns, name, a_start, a_size, a_count = struct.unpack_from("<IIHHH", data, pos + 16)
            tag = s(name)
            parts = [tag]
            for prefix, uri in pending:
                parts.append(f"xmlns:{prefix}={quoteattr(uri)}" if prefix else f"xmlns={quoteattr(uri)}")
            pending = []
            base = pos + 16 + a_start
            for i in range(a_count):
                a_ns, a_name, a_raw, _sz, _r0, a_type, a_data = struct.unpack_from(
                    "<IIIHBBI", data, base + i * a_size)
                attr = s(a_name)
                ns_uri = s(a_ns) if a_ns != NONE else ""
                if ns_uri and prefixes.get(ns_uri):
                    attr = f"{prefixes[ns_uri]}:{attr}"
                val = _BAD_XML_CHARS.sub("", _value(a_type, a_data, a_raw, strings, s(a_name)))
                parts.append(f"{attr}={quoteattr(val)}")
            out.append("  " * len(stack) + "<" + " ".join(parts) + ">")
            stack.append(tag)
        elif ctype == RES_XML_END_EL:
            tag = stack.pop() if stack else ""
            out.append("  " * len(stack) + f"</{tag}>")
        pos += csize

    if not out:
        raise AxmlError("no elements found")
    return '<?xml version="1.0" encoding="utf-8"?>\n' + "\n".join(out) + "\n"


def decode_axml(data: bytes) -> str:
    """Convert binary XML to XML text.  Raises AxmlError if the data is not valid AXML."""
    try:
        return _decode(data)
    except (struct.error, IndexError, UnicodeDecodeError) as exc:
        raise AxmlError(f"corrupt binary XML: {exc}") from exc
