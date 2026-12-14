#!/usr/bin/env python3
"""Compare Binary's read-only byte signature search using an inert fixture."""
from pathlib import Path
import sys
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
import gui_capture as harness

original=harness.fixture
def fixture(name):
    if name!="binary":
        return original(name)
    archive=Path(__file__).resolve().parent/"reference/die_win64_4.1.0.zip"
    with zipfile.ZipFile(archive) as z:
        first=z.read("signatures/generic/crypto.db").splitlines()[0]
    name_tag,order,pattern=first.decode("ascii").split(";")
    assert name_tag.startswith("CRC32 ") and order=="LE" and "+" not in pattern
    # A CRC lookup table is inert, not a program. Never launch this test file.
    return "binary.bin", bytes([0x51])*16 + bytes.fromhex(pattern)
harness.fixture=fixture
if __name__=="__main__":
    raise SystemExit(harness.main())

