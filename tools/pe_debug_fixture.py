"""Data-only PE directory fixtures: three read-only sections, no code, no entry point.

Consume as metadata in the isolated gui_capture.py harness. Never execute fixtures.
"""
from __future__ import annotations

import struct

from pe_import_fixture import fixture as import_fixture

CASES = ("pedbg32", "pedbg64")


def fixture(name: str) -> bytes:
    if name not in CASES:
        raise ValueError(f"Unknown test fixture {name!r}")
    wide = name.endswith("64")
    b = bytearray(import_fixture("imp64none" if wide else "imp32none")[:0x200])
    b.extend(bytes(0x800))

    def put(at, fmt, *values):
        struct.pack_into("<" + fmt, b, at, *values)

    opt = 0x98
    table = opt + (240 if wide else 224)
    dirs = opt + (112 if wide else 96)
    put(0x86, "H", 3)
    put(opt + 8, "I", 0x800)
    put(opt + 56, "I", 0x4000)
    put(dirs + 6 * 8, "II", 0x2010, 3 * 28)
    for i, (caption, n, size, offset) in enumerate((
        (b".rdata", 0x93, 0x200, 0x200),
        (b".debug", 0x1D0, 0x400, 0x400),
        (b".data", 0x51, 0x200, 0x800),
    )):
        put(table + i * 40, "8sIIIIIIHHI", caption, n, 0x1000 * (i + 1), size, offset,
            0, 0, 0, 0, 0x40000040)
    for i, (kind, stamp, major, minor, off, data) in enumerate((
        (2, 0x5E0BE100, 0x0102, 0x0304, 0x480,
         b"RSDS" + bytes(range(16)) + struct.pack("<I", 3) + b"example-data-only.pdb\0"),
        (12, 0x64A2BC00, 1, 0, 0x500, b"VC_FEATURE_SAMPLE_DATA\0"),
        (16, 0, 0, 0, 0, b""),
    )):
        put(0x410 + i * 28, "IIHHIIII", 0, stamp, major, minor, kind, len(data),
            off + 0x1C00 if off else 0, off)
        b[off:off + len(data)] = data
    for at, text in ((0x200, b"Static metadata sample\0"), (0x800, b"Final data section\0")):
        b[at:at + len(text)] = text
    assert len(b) == 0xA00 and b[opt+16:opt+20] == bytes(4)
    return bytes(b)
