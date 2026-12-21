#!/usr/bin/env python3
"""Offline YARA differential check. Native binaries scan only inert test data.

The classic engine is a reference in this test, never a fallback for Rust.
Use yara_prepare.py first to verify the archives and build the C oracle.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
RUST = HERE.parent
PREP = runpy.run_path(str(HERE / "yara_prepare.py"))
WORK = PREP["WORK"]
BASE = runpy.run_path(str(HERE / "parity.py"))
SOURCE = BASE["SOURCE"]
ENHANCED = "DiE_EnhancedHeuristics_by_DosX.yar"
ENHANCED_HASH = "5630dcac6074a55b8a743f04db9407237092159768f6da099d977df3741ece1c"
SUITES = ("master", "release-original", "release-repaired", "probes")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(data):
    # Compare serialized values, not Python equality (True must not equal 1).
    return json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def original_rules(suite):
    if suite == "master":
        BASE["verify_source"](SOURCE)
        src = {p.name: p.read_bytes() for p in (SOURCE / "yara_rules").glob("*.yar")}
        got = {p.name: p.read_bytes() for p in (RUST / "yara_rules").glob("*.yar")}
        require(got == src and len(got) == 8,
                "Rust rule files differ from the pinned master source")
        return src
    if suite == "probes":
        return probes()
    with PREP["verified"](HERE / "reference" / "die_win64_4.1.0.zip",
                          PREP["DIE_SHA256"]) as archive:
        src = {name: archive.read("yara_rules/" + name)
               for name in PREP["RELEASE_FILES"] if name.endswith(".yar")}
    require(len(src) == 8 and sha(src[ENHANCED]) == ENHANCED_HASH,
            "Unexpected 4.1.0 rule files")
    if suite == "release-repaired":
        # Separate, explicitly named TEMPORARY test variant. Apply only the
        # three syntax fixes visible in the author's later master snapshot.
        lines = src[ENHANCED].splitlines(keepends=True)
        require(lines[174].strip() == b"strings:" and lines[175].strip().startswith(b"$np = ") and
                b"filesize / 2" in lines[365] and b"filesize * 9 / 10" in lines[465],
                "Unexpected release syntax error sites")
        lines[174] = lines[175] = b""
        lines[365] = lines[365].replace(b" / ", b" \\ ")
        lines[465] = lines[465].replace(b" / ", b" \\ ")
        src[ENHANCED] = b"".join(lines)
    return src


def probes():
    return {
        "Alpha.v1.yar": br'''
            private rule gate { condition: filesize > 0 }
            rule z_first : fixture order {
                meta: item = "first" item = "again" numeric = 7 allowed = true
                strings: $word = "fixture" nocase ascii wide
                condition: gate and $word
            }
            rule a_second {
                strings: $full = "fixture" nocase fullword
                condition: $full
            }''',
        "Alpha.v2.yar": br'''
            rule cross_file { condition: z_first and a_second }
            rule positions {
                strings: $a = { 66 69 [1-3] 75 72 65 } $b = /f.xtu(r|s)e/i
                condition: any of them
            }''',
        "beta.yar": br'''
            import "pe"
            import "console"
            rule console_smoke { condition: filesize == 2 and console.log("test fixture") }
            rule z_first { strings: $x = "fixture" condition: $x at entrypoint }
            rule pe_file { condition: pe.is_pe and pe.number_of_sections > 0 }
            rule class_count {
                strings: $d = /[0-9]{4}/ fullword wide ascii
                condition: #d == 1 and @d == 4 and !d == 8
            }
            rule class_dependent { condition: class_count }
            rule class_wide { strings: $d = /[0-9]{4}/ fullword wide condition: $d }
            rule class_mixed { strings: $d = /[a-z]{5}/i fullword wide ascii condition: $d }
            rule class_long { strings: $d = /[0-9a-fA-F]{32}/ fullword wide ascii condition: $d }
            rule lengths { strings: $x = "word" condition: #x > 260 }
            rule repeated { strings: $a = "aaa" $b = /ab+c/ condition: any of them }
            rule unnamed { strings: $ = "fixture" $ = "word" condition: any of them }
            rule not_listed { strings: $s = "word" private condition: $s }
            rule anchored { strings: $a = "word" condition: $a at 0 }
            rule metadata { meta: enabled = false note = "test" condition: filesize == 1 }
            rule tags : one two { condition: filesize == 2 }
            rule empty { condition: filesize == 0 }''',
        "ignored.yara": b"rule must_be_ignored { condition: true }",
        "nested/ignored.yar": b"rule must_be_ignored { condition: true }",
    }


def fixtures():
    yield from BASE["fixtures"](SOURCE)
    yield "zero.bin", b""
    yield "one.bin", b"\x00"
    yield "two.bin", b"\x01\xff"
    yield "text_patterns.txt", b"fixture Fixture abc abbc fixtureX aaaaa"
    yield "wide_patterns.bin", "fixture FIXTURE".encode("utf-16le")
    yield "many.txt", b"word" * 300
    yield "digits.txt", b"0123456789abcdef0123"
    yield "mixed.txt", b" ".join((b"0123456789abcdef" * 6)[:k] for k in (20, 32, 48, 64))
    yield "wide_digits.bin", ("0123456789abcdef" * 3).encode("utf-16le")
    for n, token in enumerate(("123456", "z1234", "z1234!", "1234x", "sTrInGs", " abcde ")):
        yield f"wide_word_{n}.bin", token.encode("utf-16le")
    for n in (31, 32, 33, 63, 64, 65, 128, 256, 257):
        yield f"wide_hex_{n}.bin", ("a" * n).encode("utf-16le")
    yield "spectrum.bin", bytes(range(256)) * 4
    # Inert, non-executable read-only data sections with file-offset markers.
    for wide in (False, True):
        data = bytearray(BASE["pe"](wide))
        struct.pack_into("<I", data, 152 + 16, 0x1010)
        data[0x210:0x217] = b"fixture"
        yield f"marker_pe{64 if wide else 32}.bin", bytes(data)
    elf = bytearray(512)
    elf[:7] = b"\x7fELF\x01\x01\x01"
    struct.pack_into("<HHIIIIIHHHHHH", elf, 16, 2, 3, 1, 0x8048100, 52, 0, 0, 52, 32, 1, 40, 0, 0)
    struct.pack_into("<8I", elf, 52, 1, 0, 0x8048000, 0x8048000, 512, 512, 4, 4096)
    elf[0x100:0x107] = b"fixture"
    yield "marker_elf32.bin", bytes(elf)


def run(exe, arguments, cwd):
    env = dict(os.environ)
    env["BINARYFACET_DATA"] = str(RUST)
    p = subprocess.run([str(exe), *map(str, arguments)], cwd=cwd,
                       stdin=subprocess.DEVNULL, capture_output=True,
                       timeout=480, shell=False, env=env,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return p.returncode, p.stdout, p.stderr.decode("utf-8", "replace")


def first_difference(expected, actual, path=""):
    if type(expected) != type(actual):
        return f"{path}: {type(expected).__name__} != {type(actual).__name__}"
    if isinstance(expected, dict):
        if expected.keys() != actual.keys():
            return f"{path}: missing/extra keys {sorted(set(expected) ^ set(actual))}"
        for key in expected:
            difference = first_difference(expected[key], actual[key], path + "." + key)
            if difference:
                return difference
    elif isinstance(expected, list):
        for i, (x, y) in enumerate(zip(expected, actual)):
            difference = first_difference(x, y, f"{path}[{i}]")
            if difference:
                return difference
        if len(expected) != len(actual):
            return f"{path}: {len(expected)} != {len(actual)} entries"
    elif expected != actual:
        return f"{path}: {expected!r} != {actual!r}"
    return None


def scan(suite, native, oracle, directory, data, rules=None):
    if rules is None:
        rules = original_rules(suite)
    for name, blob in {**rules, **data}.items():
        dst = directory / name
        require(dst.resolve().is_relative_to(directory.resolve()) and not dst.exists(),
                f"Bad fixture: {name}")
        dst.parent.mkdir(exist_ok=True, parents=True)
        dst.write_bytes(blob)
    names = sorted(n for n in rules if "/" not in n and n.lower().endswith(".yar"))
    summary = {"suite": suite, "files": {n: sha(rules[n]) for n in sorted(rules)},
               "root_count": len(names), "differences": []}
    ca, raw, ce = run(oracle, [len(names), *names, *data], directory)
    args = ["--json", "--no-signatures", "--no-analysis", "--check-yara",
            "--yara-rules", directory, "--", *data]
    if suite == "release-original":
        na, _, ne = run(native, args, directory)
        require(ca == 6 and ENHANCED in ce and "$np" in ce and "regular expression" in ce,
                f"Unexpected classic diagnostics: {ca} {ce[:1200]}")
        require(na != 0 and ENHANCED in ne and "$np" in ne and "regular expression" in ne,
                f"Unexpected native diagnostics: {na} {ne[:1200]}")
        summary.update(outcome="both-reject-invalid-source", scans=0,
                       classic_diagnostics=ce.strip().splitlines(),
                       native_diagnostics=[s for s in ne.splitlines() if s.startswith("error[")])
        return summary
    require(ca == 0, f"Reference failed: {ca} {ce[:1200]}")
    classic = json.loads(raw)
    require(classic["version"] == "4.5.2", "Wrong classic libyara version")
    require(len(classic["scans"]) == len(data), "Missing reference scans")
    na, raw, ne = run(native, args, directory)
    require(na == 0, f"Rust failed: {na} {ne[:1500]}")
    native_scans = json.loads(raw)
    require(isinstance(native_scans, list) and len(native_scans) == len(data),
            "Missing native scans")
    count = re.search(r"(?m)^(\d+) YARA rules compiled", ne)
    require(count and int(count[1]) == classic["rules"],
            f"Compiled rule count differs from {classic['rules']}: {ne[:300]}")
    warnings = re.search(r"(?m)^(\d+) nonfatal YARA compiler warnings", ne)
    summary.update(scans=len(data), rules=classic["rules"],
                   classic_warnings=classic["warnings"], rust_warnings=int(warnings[1]) if warnings else 0,
                   classic_callbacks=0, classic_matches=0, rust_matches=0,
                   classic_patterns=0, rust_patterns=0, details={})
    for name, ref, got in zip(data, classic["scans"], native_scans):
        require(ref["fixture"] == name and ref["status"] == 0 and ref["too_many_matches"] == 0,
                f"{name}: incomplete reference scan")
        require(got.get("file") == name and got.get("size") == len(data[name])
                and "yara" in got and "error" not in got
                and not any(w.startswith("YARA:") for w in got["warnings"]),
                f"{name}: missing native scan or YARA error: {got.get('warnings')}")
        summary["classic_callbacks"] += ref["callbacks"]
        row = summary["details"][name] = {}
        for label, hits in (("classic", ref["matches"]), ("rust", got["yara"])):
            summary[label + "_matches"] += len(hits)
            summary[label + "_patterns"] += sum(len(h["patterns"]) for h in hits)
            row[label + "_sha256"] = sha(encoded(hits))
            row[label + "_ids"] = [h["namespace"] + ":" + h["id"] for h in hits]
        if encoded(ref["matches"]) != encoded(got["yara"]):
            difference = first_difference(ref["matches"], got["yara"])
            summary["differences"].append({"fixture": name, "first_difference": difference})
            print(f"{suite}/{name}: {difference}", flush=True)
            (directory / (name + ".difference.json")).write_text(json.dumps(
                {"classic": ref["matches"], "rust": got["yara"]}, indent=2), encoding="utf-8")
    summary["outcome"] = "different" if summary["differences"] else "identical-on-fixtures"
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=["all", *SUITES], default="all")
    parser.add_argument("--exe", type=Path, default=RUST / "target/debug/binaryfacet.exe")
    parser.add_argument("--oracle", type=Path, default=WORK / "build/Release/yara_oracle.exe")
    parser.add_argument("--record", action="store_true",
                        help="After a complete, passing run, write tools/yara-baseline.json")
    args = parser.parse_args()
    require(not args.record or args.suite == "all", "Recording requires every suite")
    data = dict(fixtures())
    require(len(data) >= 56, "Expected both shared and dedicated YARA fixtures")
    result = {"xyara_revision": PREP["XYARA_COMMIT"], "classic_engine": "4.5.2",
              "release_sha256": PREP["DIE_SHA256"], "master_revision": BASE["DB_REV"],
              "fixtures": {n: sha(d) for n, d in data.items()}, "suites": []}
    oracle = args.oracle.resolve(strict=True)
    with tempfile.TemporaryDirectory(dir=WORK, prefix="yara-test-") as tmp:
        # Keep a consistent snapshot while other binaries are rebuilt.
        exe = Path(tmp) / args.exe.name
        shutil.copyfile(args.exe.resolve(strict=True), exe)
        for suite in (SUITES if args.suite == "all" else (args.suite,)):
            path = Path(tmp) / suite
            path.mkdir()
            print(f"{suite}: comparing...", flush=True)
            row = scan(suite, exe, oracle, path, data)
            result["suites"].append(row)
            print(f"{suite}: {row['outcome']}; {row.get('rules', 0)} rules, "
                  f"{row['scans']} files, {row.get('classic_matches', 0)} reference matches, "
                  f"{row.get('classic_patterns', 0)} pattern locations, "
                  f"{len(row['differences'])} differing files", flush=True)
            for diff in path.glob("*.difference.json"):
                shutil.copyfile(diff, WORK / f"{suite}-{diff.name}")
    report = WORK / f"result-{args.suite}.json"
    rendered = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    report.write_text(rendered, encoding="utf-8")
    if any(row["differences"] for row in result["suites"]):
        return 1
    if args.record:
        (HERE / "yara-baseline.json").write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"YARA parity test failed: {error}", file=sys.stderr)
        sys.exit(2)
