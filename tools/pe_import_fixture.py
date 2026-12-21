"""Deterministic, data-only PE import samples for the Windows inspector QA.

No entry point, code or executable sections. Only test metadata with fictional
DLL names. The samples are for *reading* as data and must never be executed.

From rust/: python -I -B tools/pe_import_fixture.py [--dumpbin] [--emit]
Default: compile the actual dependency-free GUI model with rustc, compare all
rows/metadata in a temporary directory, and fail on the first mismatch.
--dumpbin also checks the well-formed fixtures with installed x64 MSVC.
--emit retains .bin and expected .json under target/pe-import-fixtures.
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "target" / "pe-import-fixtures"
PRIMARY_CASES = (
    "imp32", "imp64", "imp32none", "imp64none", "imp32ordinal",
    "imp32named", "imp32nooft", "imp64nooft", "imp32truncated",
)
CASES = PRIMARY_CASES + ("imp32many", "imp64many", "imp32reversed", "imp32emptydll", "imp32meta")
MIXED = (
    ("ALPHA.dll", (("AlphaTitle", 0), (None, 42), ("AlphaVersion", 0x123))),
    ("BetaCase.DLL", (("BetaFormat", 7), ("BetaSize", 0x3B), (None, 513))),
)


class Layout(NamedTuple):
    data_size: int
    int_rva: int
    iat_rva: int
    dll_rva: int
    symbol_rva: int
    spacing: int


def _layout(name: str):
    if name.endswith("many"):
        return Layout(0xC000, 0x1400, 0x2000, 0x3000, 0x4000, 0x80)
    return Layout(0x400, 0x1080, 0x1100, 0x1180, 0x1200, 0x20)


def _many():
    def library(i):
        if i == 2:
            return "ArchiveNameWithMoreThanFiftyCharactersForTheImportTable02.dll"
        return f"{('ALPHA', 'Alpha', 'alpha')[i % 3]}{i}.{('dll', 'DLL')[i % 2]}"

    def symbol(i, j):
        if j == 2:
            return (f"FunctionWithMoreThanFiftyCharactersForTheImportTable{i:02}LongName", 0x372)
        if j % 4 == 3:
            return (None, 1000 + 100 * i + j)
        return (f"{('Title', 'title', 'TITLE')[j % 3]}{j}Item{i}{('A', 'a')[j % 2]}", j + i * 0x20)

    return tuple((library(i), tuple(symbol(i, j) for j in range(18))) for i in range(14))


def _spec(name: str):
    if name not in CASES:
        raise ValueError(f"Unknown PE import test case: {name}")
    if name.endswith("many"):
        return _many()
    if name.endswith("reversed"):
        return MIXED[::-1]
    if name.endswith("emptydll"):
        return (("EmptyList.dll", ()), MIXED[0])
    if name.endswith("none"):
        return ()
    if name.endswith("named"):
        return (("ALPHA.dll", (("AlphaTitle", 0), ("AlphaVersion", 0x123))),)
    if name.endswith("ordinal"):
        return (("BetaCase.DLL", ((None, 1), (None, 42), (None, 65535))),)
    return MIXED


def fixture(name: str) -> bytes:
    """Build a data-only PE header and its read-only .idata section."""
    libraries = _spec(name)
    wide = name.startswith("imp64")
    width, entry = (8, "Q") if wide else (4, "I")
    opt_size = 240 if wide else 224
    layout = _layout(name)
    b = bytearray(0x200 + layout.data_size)

    def put(at, fmt, *values):
        struct.pack_into("<" + fmt, b, at, *values)

    def string(at, text):
        encoded = text.encode("ascii") + b"\0"
        b[at:at + len(encoded)] = encoded

    b[:2] = b"MZ"
    put(0x3C, "I", 0x80)
    put(0x80, "4sHHIIIHH", b"PE\0\0", 0x8664 if wide else 0x14C,
        1, 0, 0, 0, opt_size, 0x2022 if wide else 0x2102)
    opt = 0x98
    put(opt, "H", 0x20B if wide else 0x10B)
    put(opt + 8, "I", layout.data_size)
    if wide:
        put(opt + 24, "Q", 0x140000000)
    else:
        put(opt + 24, "II", 0x1000, 0x400000)
    put(opt + 32, "II", 0x1000, 0x200)
    put(opt + 40, "HHHHHH", 6, 0, 0, 0, 6, 0)
    put(opt + 56, "II", 0x1000 + ((layout.data_size + 4095) & ~4095), 0x200)
    put(opt + 68, "H", 3)
    dirs = opt + (112 if wide else 96)
    put(dirs - 4, "I", 16)
    put(opt + opt_size, "8sIIIIIIHHI", b".idata", layout.data_size, 0x1000, layout.data_size,
        0x200, 0, 0, 0, 0, 0x40000040)
    if not libraries:
        return bytes(b)

    # RVA 0x1000 = file offset 0x200. All named lookups have distinct hints.
    put(dirs + 8, "II", 0x1000, 20 * (len(libraries) + 1))
    slots = sum(len(symbols) + 1 for _, symbols in libraries)
    put(dirs + 12 * 8, "II", layout.iat_rva, width * slots)
    k = 0
    for i, (dll, symbols) in enumerate(libraries):
        oft = 0 if name.endswith("nooft") else layout.int_rva + k * width
        dll_rva = layout.dll_rva + i * layout.spacing
        stamp, chain = (0x5E0BE100, 0xFFFFFFFF) if name.endswith("meta") else (0, 0)
        put(0x200 + 20 * i, "IIIII", oft, stamp, chain, dll_rva, layout.iat_rva + k * width)
        string(dll_rva - 0xE00, dll)
        for symbol, value in symbols:
            if symbol is None:
                thunk = (1 << (width * 8 - 1)) | value
            else:
                thunk = layout.symbol_rva + k * layout.spacing
                put(thunk - 0xE00, "H", value)
                string(thunk - 0xE00 + 2, symbol)
            if oft:
                put(layout.int_rva - 0xE00 + k * width, entry, thunk)
            put(layout.iat_rva - 0xE00 + k * width, entry, thunk)
            k += 1
        k += 1  # zero terminator
    if name.endswith("truncated"):
        # Incomplete second DLL's first hint/name. No unbounded walks allowed.
        return bytes(b[:0x481])
    return bytes(b)


def _entry(i: int) -> int:
    for _ in range(8):
        i = (i >> 1) ^ (0x82F63B78 if i & 1 else 0)
    return i


_TABLE = [_entry(i) for i in range(256)]


def _crc(text: str) -> int:
    # Formats-1dd7191d: XBinary::getStringCustomCRC32 uses seed 0, not ~0.
    crc = 0
    for octet in text.encode("ascii"):
        crc = (crc >> 8) ^ _TABLE[(crc ^ octet) & 255]
    return crc ^ 0xFFFFFFFF


def expected(name: str) -> dict:
    """Independent data/Qt cell oracle from the declared test case, not the parser.

    FormatWidgets-d18a01c7: PEProcessData::process, TYPE_IMPORT[_FUNCTION].
    Formats-1dd7191d: XPE::getImportRecords, getImportHash{32,64} and
    getImportPositionHashes(false). Uses the ORIGINAL library case and bare
    decimal ordinal in hashes. Displayed ordinals are hexadecimal instead.
    """
    libraries = _spec(name)
    wide = name.startswith("imp64")
    width = 8 if wide else 4
    layout = _layout(name)
    records, rows = [], []
    for i, (dll, symbols) in enumerate(libraries):
        first = sum(len(prev) + 1 for _, prev in libraries[:i])
        oft = 0 if name.endswith("nooft") else layout.int_rva + first * width
        iat = layout.iat_rva + first * width
        fields = [oft, 0, 0, layout.dll_rva + i * layout.spacing, iat]
        if name.endswith("meta"):
            fields[1:3] = [0x5E0BE100, 0xFFFFFFFF]
        if name.endswith("truncated") and i == 1:
            symbols = ()  # not enough bytes for the first hint/name
        names = [s if s is not None else str(n) for s, n in symbols]
        records.extend((dll, text) for text in names)
        phash = _crc("".join(names))
        funcs = []
        for j, (symbol, value) in enumerate(symbols):
            ordinal = symbol is None
            hint_off = layout.symbol_rva - 0xE00 + layout.spacing * (first + j)
            raw = (1 << (width * 8 - 1)) + value if ordinal else hint_off + 0xE00
            funcs.append({
                "index": j, "offset": (oft or iat) - 0xE00 + j * width,
                "iat_offset": iat - 0xE00 + j * width,
                "name_offset": None if ordinal else hint_off + 2,
                "thunk": raw, "ordinal": value if ordinal else 0,
                "hint": 0 if ordinal else value, "name": symbol or "",
                "cells": [str(j), "" if ordinal else f"{raw:0{width * 2}x}",
                          f"{value:0{width * 2}x}" if ordinal else "",
                          "" if ordinal else f"{value:04x}", symbol or ""],
            })
        rows.append({
            "index": i, "offset": 0x200 + i * 20, "fields": fields, "hash": phash,
            "name": dll, "functions": funcs,
            "cells": [str(i), *(f"{v:08x}" for v in [*fields, phash]), dll],
            "info_cells": [str(i), dll, "", ""],
        })
    payload = fixture(name)
    return {
        "fixture": name, "sha256": hashlib.sha256(payload).hexdigest(),
        "bytes": len(payload), "wide": wide, "image_base": 0x140000000 if wide else 0x400000,
        "directory_rva": 0x1000 if rows else 0,
        "directory_offset": 0x200 if rows else None,
        "directory_size": 20 * (len(rows) + 1) if rows else 0,
        "hash32": _crc("".join(d + f for d, f in records)),
        "hash64": sum(_crc(d + " " + f) for d, f in records),
        "libraries": rows,
    }


def _emit():
    OUT.mkdir(parents=True, exist_ok=True)
    for name in CASES:
        item = expected(name)
        (OUT / f"{name}.bin").write_bytes(fixture(name))
        (OUT / f"{name}.json").write_text(json.dumps(item, indent=2) + "\n", encoding="utf-8")
        print(f"{name:16} {item['hash64']:016x} {item['hash32']:08x}",
              " ".join(f"{r['hash']:08x}" for r in item["libraries"]))


# This temporary harness tests the exact GUI model, not an approximate CLI
# substitute. It reads fixture bytes from a file, and never invokes them.
_HARNESS = r'''
#[path = r#"MODEL_PATH"#] mod pe_import_model;
fn value(o: Option<usize>) -> String {
    o.map(|x| x.to_string()).unwrap_or_default()
}
fn main() {
    use pe_import_model::{Imports, LIBRARY_HEADERS, FUNCTION_HEADERS, INFO_HEADERS};
    println!("headers\t{}\t{}\t{}", LIBRARY_HEADERS.join("\t"),
        FUNCTION_HEADERS.join("\t"), INFO_HEADERS.join("\t"));
    let data = std::fs::read(std::env::args_os().nth(1).unwrap()).unwrap();
    let m = Imports::parse(&data);
    println!("summary\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        u8::from(m.wide), m.image_base, m.directory_rva, m.directory_size,
        value(m.directory_offset), m.hash32, m.hash64, u8::from(m.limited), m.libraries.len());
    for d in &m.libraries {
        println!("descriptor\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            d.index, d.offset, d.original_first_thunk, d.timestamp, d.forwarder_chain,
            d.name_rva, d.first_thunk, d.hash, d.name, d.functions.len(), value(m.offset(d.name_rva)));
        println!("table\t{}\t{}", d.cells().join("\t"), d.info_cells().join("\t"));
        for f in &d.functions {
            println!("function\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                f.index, f.offset, value(f.iat_offset), value(f.name_offset),
                f.thunk, f.ordinal, f.hint, f.name, f.cells(m.wide).join("\t"));
        }
    }
}
'''


def _lines(item):
    def line(*values):
        return "\t".join("" if x is None else str(x) for x in values)

    yield line("headers", "#", "OriginalFirstThunk", "TimeDateStamp", "ForwarderChain", "Name",
               "FirstThunk", "Hash", "Name", "#", "Thunk", "Ordinal", "Hint", "Name",
               "#", "Name", "Tags", "Description")
    yield line("summary", int(item["wide"]), item["image_base"], item["directory_rva"],
               item["directory_size"], item["directory_offset"], item["hash32"], item["hash64"],
               0, len(item["libraries"]))
    for d in item["libraries"]:
        yield line("descriptor", d["index"], d["offset"], *d["fields"], d["hash"], d["name"],
                   len(d["functions"]), d["fields"][3] - 0xE00)
        yield line("table", *d["cells"], *d["info_cells"])
        for f in d["functions"]:
            yield line("function", f["index"], f["offset"], f["iat_offset"], f["name_offset"],
                       f["thunk"], f["ordinal"], f["hint"], f["name"], *f["cells"])


def _run(argv, work: Path, timeout=15):
    result = subprocess.run(argv, shell=False, stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=timeout, cwd=work, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if result.returncode:
        details = (result.stdout + result.stderr).decode("utf-8", "replace")
        raise ValueError(f"{Path(argv[0]).name} exit {result.returncode}:\n{details[:2000]}")
    return result.stdout.decode("utf-8", "replace").splitlines()


def _compile(work: Path):
    compiler = shutil.which("rustc")
    if not compiler:
        raise ValueError("rustc not on PATH")
    model = ROOT / "src/gui/pe_import_model.rs"
    if not model.is_file():
        raise ValueError(f"Missing GUI data model: {model}")
    source = work / "check.rs"
    source.write_text(_HARNESS.replace("MODEL_PATH", model.as_posix()), encoding="utf-8")
    program = work / ("check.exe" if os.name == "nt" else "check")
    _run([compiler, "--edition=2024", "-Adead_code", str(source), "-o", str(program)], work, 90)
    return program


def _match(case, reference, observed):
    if reference != observed:
        diff = difflib.unified_diff(reference, observed, fromfile="oracle", tofile="actual", n=1, lineterm="")
        raise ValueError(f"{case}:\n" + "\n".join(diff)[:2200])


def _check_model(program, work, case, item):
    observed = _run([str(program), str(work / (case + ".bin"))], work)
    reference = list(_lines(item))
    _match(case, reference, observed)
    return sum(row.count("\t") for row in reference)


def _dumpbin():
    for key in ("ProgramFiles(x86)", "ProgramFiles"):
        if key in os.environ:
            base = Path(os.environ[key]) / "Microsoft Visual Studio"
            candidates = sorted(base.glob("*/*/VC/Tools/MSVC/*/bin/Hostx64/x64/dumpbin.exe"))
            if candidates:
                return candidates[-1]
    raise ValueError("No x64 MSVC dumpbin installed")


def _check_dumpbin(exe, work, case, item):
    # dumpbin displays import addresses as VAs and hints in hex, but ordinals
    # in decimal. Bound-style descriptors include the raw thunk column.
    lines = _run([exe, "/nologo", "/imports", work / (case + ".bin")], work)
    expected_rows = []
    observed = []
    for lib in item["libraries"]:
        oft, stamp, chain, _, iat = lib["fields"]
        base = item["image_base"]
        expected_rows.extend([lib["name"], f"{base + iat:X} Import Address Table",
                              f"{base + oft if oft else 0:X} Import Name Table",
                              f"{stamp:X} time date stamp", f"{chain:X} Index of first forwarder reference"])
        for f in lib["functions"]:
            prefix = f"{f['thunk']:08X} " if stamp else ""
            name = f"Ordinal {f['ordinal']}" if f["ordinal"] else f"{f['hint']:X} {f['name']}"
            expected_rows.append(prefix + name)
    started = False
    for line in lines:
        text = " ".join(line.split())
        if text == "Section contains the following imports:":
            started = True
        elif text == "Summary":
            break
        elif started and text:
            observed.append(re.sub(r"( time date stamp).*", r"\1", text))
    if "File Type: DLL" not in lines:
        raise ValueError(f"{case}: unexpected dumpbin output. English MSVC required.")
    _match(case + " dumpbin", expected_rows, observed)


def _check_known(item):
    # Manually transcribed hashes from the pinned 4.1.0 release on these exact
    # inert files (reference-imp*-impbase, -impedge1 and -impstress). Absence
    # of imports disables the inspector button; no empty-view hash is assumed.
    case = item["fixture"]
    if case.endswith("none"):
        return
    golden = {
        "imp32named": (0xF44E6A19, 0x2040D018),
        "imp32ordinal": (0x21ABB21A4, 0xECC0F924),
        "imp32truncated": (0x144B14588, 0xA89FFBFB),
        "imp32emptydll": (0x144B14588, 0xA89FFBFB),
        "imp32reversed": (0x30C88CC4E, 0x9EAB4B41),
        "imp32many": (0x7A5FAD0E66, 0x986F31DE),
        "imp64many": (0x7A5FAD0E66, 0x986F31DE),
    }
    if (item["hash64"], item["hash32"]) != golden.get(case, (0x30C88CC4E, 0x8C275F7C)):
        raise ValueError(f"{case}: incorrect release hash")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--emit", action="store_true", help="Save generated samples and expected data")
    parser.add_argument("--dumpbin", action="store_true", help="Cross-check against English MSVC dumpbin")
    args = parser.parse_args()
    dumpbin = _dumpbin() if args.dumpbin else None
    target = ROOT / "target"
    if target.resolve() != target or OUT.resolve() != OUT:
        raise ValueError("Refusing non-local QA directory")
    target.mkdir(exist_ok=True)
    stats = {"samples": len(CASES), "libraries": 0, "functions": 0, "model_values": 0,
             "well_formed_dumpbin_checks": 0}
    with tempfile.TemporaryDirectory(prefix="pe-oracle-", dir=target) as tmp:
        work = Path(tmp)
        program = _compile(work)
        for case in CASES:
            item = expected(case)
            _check_known(item)
            (work / f"{case}.bin").write_bytes(fixture(case))
            stats["libraries"] += len(item["libraries"])
            stats["functions"] += sum(len(d["functions"]) for d in item["libraries"])
            stats["model_values"] += _check_model(program, work, case, item)
            if dumpbin and not case.endswith("truncated"):
                _check_dumpbin(dumpbin, work, case, item)
                stats["well_formed_dumpbin_checks"] += 1
    if args.emit:
        _emit()
    print(json.dumps(stats))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"PE import verification failed: {error}")
