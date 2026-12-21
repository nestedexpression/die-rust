#!/usr/bin/env python3
"""Compare custom rule semantics against the pinned classic release.
All fixture headers are inert, with only read-only sections and text.
"""
import argparse
import json
from pathlib import Path
import runpy
import shutil
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
RUST = HERE.parent
DRIVER = runpy.run_path(str(HERE / "yara_parity.py"))
WORK = DRIVER["WORK"]


def inputs():
    yield from DRIVER["fixtures"]()
    # Synthetic object headers, no code. Distinguish mapped data from
    # zero offsets, file headers and ordinary text without an entry point.
    for wide in (False, True):
        base = bytearray(DRIVER["BASE"]["pe"](wide))
        struct.pack_into("<I", base, 152 + 16, 0x1000)
        yield f"data_{int(wide)}.bin", bytes(base)
        base[512:544] = b"text: fixture".ljust(32)
        yield f"at5_{int(wide)}.bin", bytes(base)
        struct.pack_into("<I", base, 152 + 16, 0x180)
        yield f"header_{int(wide)}.bin", bytes(base)
    # ELF64 data-only object with a read-only segment and a text marker.
    elf = bytearray(512)
    elf[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", elf, 16, 2, 62, 1, 0x401100, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    struct.pack_into("<IIQQQQQQ", elf, 64, 1, 4, 0, 0x401000, 0x401000, 512, 512, 4096)
    elf[256:269] = b"text: fixture"
    yield "data_elf64.bin", bytes(elf)


def rules():
    return {
        "entrypoint.yar": br'''
            // The string "entrypoint" is not a keyword within metadata.
            rule ep_defined { condition: defined entrypoint }
            rule ep_zero { condition: entrypoint == 0 }
            rule ep_none { condition: not defined entrypoint }
            rule ep_positive { condition: entrypoint > 0 and entrypoint < filesize }
            rule ep_undef_math { condition: not defined (entrypoint + 1) }
            rule ep_math {
                meta: description = "marker near entrypoint"
                strings: $word = "fixture"
                condition: $word at entrypoint + 6
            }
            rule ep_read { condition: defined entrypoint and uint8(entrypoint) == 0x74 }
            rule ep_range {
                strings: $word = "fixture"
                condition: $word in (entrypoint .. entrypoint + 12)
            }
            rule ep_index {
                strings: $word = "fixture"
                condition: $word and @word[1] == entrypoint + 6
            }
            rule ep_anchor {
                strings: $word = "fixture"
                condition: $word at entrypoint
            }
        ''',
        "groups.v1.yar": br'''
            global rule gate { condition: filesize > 0 }
            private rule active { condition: filesize < 65536 }
            rule fixed { condition: active and filesize == 512 }
            rule word_count {
                strings: $foo = "word" $bar = "abc" nocase
                condition: #foo > 2 or #bar > 0
            }
            rule tag_meta : a b {
                meta: id = 4 id = 5 category = "entrypoint" flag = true
                strings: $a = /[a-z]{3}/i fullword wide ascii
                condition: #a > 0
            }
        ''',
        "groups.v2.yar": br'''
            rule group { condition: word_count or fixed }
        ''',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, default=RUST / "target/debug/binaryfacet.exe")
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    oracle = WORK / "build/Release/yara_oracle.exe"
    fixtures = dict(inputs())
    with tempfile.TemporaryDirectory(dir=WORK, prefix="yara-custom-") as work:
        tmp = Path(work)
        cli = tmp / "binaryfacet.exe"
        shutil.copyfile(args.exe, cli)
        row = DRIVER["scan"]("custom", cli, oracle, tmp, fixtures, rules())
        print(f"{row['rules']} custom declarations, {row['scans']} files, "
              f"{row['classic_matches']} reference matches, {row['classic_patterns']} locations, "
              f"{len(row['differences'])} differing files")
        report = {"fixture_sha256": {k: DRIVER["sha"](v) for k,v in fixtures.items()}, "suite": row}
        text = json.dumps(report,indent=2,sort_keys=True) + "\n"
        (WORK / "result-custom.json").write_text(text,encoding="utf-8")
        if row["differences"]:
            for f in tmp.glob("*.difference.json"):
                shutil.copyfile(f,WORK / ("custom-" + f.name))
            return 1
        if args.record:
            (HERE / "yara-custom-baseline.json").write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError) as err:
        print(f"Custom YARA test failed: {err}", file=sys.stderr)
        sys.exit(2)
