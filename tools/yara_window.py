#!/usr/bin/env python3
"""Compare Rust dialog scanning with the release build of XYara's exact YARA.
No scan input is ever executed. The C executable is a test-only oracle.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
RUST = HERE.parent
WORK = HERE / "yara-ref"
PARITY = runpy.run_path(str(HERE / "yara_parity.py"))
PREP = PARITY["PREP"]
require = PARITY["require"]
encoded = PARITY["encoded"]
sha = PARITY["sha"]
PROFILE = {"stock": ("release-original", "yara_rules_4.1.0"), "supplied": ("master", "yara_rules")}


def fixtures():
    yield from PARITY["fixtures"]()
    # Read-only data sections with either nonprinting names or appended text.
    for wide in (False, True):
        data = bytearray(PARITY["BASE"]["pe"](wide))
        offset = 152 + (240 if wide else 224)
        data[offset:offset+8] = b"d\x01ata\0\0\0"
        yield f"data_name_{int(wide)}.bin", bytes(data)
        data[offset:offset+8] = b".rdata\0\0"
        yield f"appended_text_{int(wide)}.bin", bytes(data) + b"documentation\n" * 300


def load(name):
    suite, subdir = PROFILE[name]
    rules = PARITY["original_rules"](suite)
    folder = RUST / subdir
    originals = {p.name: p.read_bytes() for p in folder.glob("*.yar")}
    require(rules == originals, f"{name}: staged rule hashes differ")
    if name == "stock":
        with PREP["verified"](HERE / "reference" / "die_win64_4.1.0.zip", PREP["DIE_SHA256"]) as archive:
            require((folder / "info.ini").read_bytes() == archive.read("yara_rules/info.ini"),
                    "stock info.ini differs")
    return rules


def reference(oracle, temp, name, inputs):
    sources = load(name)
    names = sorted(sources)
    for file, text in sources.items():
        (temp / file).write_bytes(text)
    for file, text in inputs.items():
        (temp / file).write_bytes(text)
    code, raw, log = PARITY["run"](oracle, ["--window", len(names), *names, *inputs], temp)
    require(code == 0, f"{name}: classic reference failed ({code}): {log[-750:]}")
    data = json.loads(raw)
    require(data["version"] == "4.5.2" and len(data["scans"]) == len(inputs),
            f"{name}: unexpected reference version/output count")
    entries, groups, records, accepted = [], {}, [], {}
    for line in log.splitlines():
        p = line.split("\t")
        if p[0] == "D":
            entries.append(dict(file=p[2], line=int(p[3]), message=p[4], is_error=p[1] == "error"))
        elif p[0] == "N":
            groups[p[1]] = int(p[2])
        elif p[0] == "R":
            records.append(p[1])
        elif p[0] == "F":
            accepted[p[1]] = int(p[2]) == 0
    require(len(accepted) == len(names), f"{name}: reference did not try every file")
    require(sum(groups.values()) == data["rules"], f"{name}: incomplete namespace accounting")
    require(sum(not d["is_error"] for d in entries) == data["warnings"],
            f"{name}: warning count differs")
    details = {}
    for file, scan in zip(inputs, data["scans"]):
        require(scan["fixture"] == file and not scan["status"] and not scan["too_many_matches"],
                f"{name}/{file}: incomplete scan")
        details[file] = dict(callbacks=scan["callbacks"], matches=scan["matches"])
    profile = dict(sources={n: sha(sources[n]) for n in names},
                   admitted=accepted, groups=groups, diagnostics=entries,
                   enhanced_declarations=records, declarations=data["declarations"], rule_count=data["rules"])
    require(len(data["declarations"]) == data["rules"], f"{name}: declaration count mismatch")
    print(name, "rules",data["rules"],"files",len(details),"matches",
          sum(len(x["matches"]) for x in details.values()),
          "errors",sum(x["is_error"] for x in entries), "warnings",data["warnings"], flush=True)
    return profile, details


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oracle", type=Path, default=WORK / "build/Release/yara_oracle.exe")
    parser.add_argument("--record", action="store_true", help="Save a passing window comparison baseline")
    parser.add_argument("--collect-only", action="store_true", help="Only update ignored reference reports")
    parser.add_argument("--write-catalog", action="store_true",
                        help="Recreate the source-hash-keyed stock compiler messages")
    args = parser.parse_args()
    require(not (args.collect_only and args.record), "A baseline requires paired scans")
    inputs = dict(fixtures())
    require(len(inputs) >= 60, "Missing inputs")
    with tempfile.TemporaryDirectory(dir=WORK, prefix="dialog-") as work:
        root = Path(work)
        combined = {}
        for profile in PROFILE:
            folder = root / profile
            folder.mkdir()
            info, scans = reference(args.oracle.resolve(strict=True),folder,profile,inputs)
            combined[profile] = dict(**info, scans=scans)
        output = json.dumps(combined, ensure_ascii=False, indent=2) + "\n"
        (WORK / "window-reference.json").write_text(output,encoding="utf-8")
        catalog = {}
        for profile in combined.values():
            for source, digest in profile["sources"].items():
                catalog[digest] = [d for d in profile["diagnostics"] if d["file"] == source]
        catalog_json = json.dumps(catalog, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        catalog_path = RUST / "src" / "yara_classic.json"
        if args.write_catalog:
            catalog_path.write_text(catalog_json,encoding="utf-8")
        elif not args.collect_only:
            require(catalog_path.read_text(encoding="utf-8") == catalog_json,
                    "Per-source compiler diagnostic catalog differs")
        if args.collect_only:
            return
        (root / "reference.json").write_text(output,encoding="utf-8")
        env = dict(os.environ)
        env["STRATA_LOCAL_YARA"] = "1"
        env["STRATA_TEST_YARA_WINDOW"] = str(root)
        tested = subprocess.run(["cargo", "test", "--offline", "--locked", "--all-features", "--lib",
                        "-j","2","yara::tests::compare_window_oracle","--","--ignored","--nocapture"],
                       cwd=RUST, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=600)
        log = (tested.stdout + tested.stderr).decode("utf-8", "replace")
        print(log, flush=True)
        require(tested.returncode == 0 and "test result: ok. 1 passed;" in log
                and all(f"{profile}: {len(inputs)} file pairs" in log for profile in PROFILE)
                and "stock: 2424 complete declarations; 2 abandoned" in log
                and "supplied: 10045 complete declarations; 0 abandoned" in log,
                "Incomplete or different window comparison")
        summary = {
            "xyara_revision": PREP["XYARA_COMMIT"], "classic_engine":"4.5.2", 
            "release_sha256": PREP["DIE_SHA256"], "master_revision": PARITY["BASE"]["DB_REV"],
            "fixtures": {n: sha(d) for n, d in inputs.items()}, "profiles": {}
        }
        for profile, data in combined.items():
            scans = data["scans"]
            summary["profiles"][profile] = dict(
                compiler_slots=data["rule_count"], sources=data["sources"], groups=data["groups"],
                declaration_sha256=sha(encoded(data["declarations"])),
                warnings=sum(not d["is_error"] for d in data["diagnostics"]),
                errors=[d for d in data["diagnostics"] if d["is_error"]],
                diagnostics_sha256=sha(encoded(data["diagnostics"])),
                paired_scans=len(scans), differing_scans=0,
                matches=sum(len(d["matches"]) for d in scans.values()),
                pattern_locations=sum(len(m["patterns"]) for d in scans.values() for m in d["matches"]),
                records={n: sha(encoded(d["matches"])) for n,d in scans.items()})
        text = json.dumps(summary, indent=2, sort_keys=True) + "\n"
        (WORK / "window-comparison.json").write_text(text, encoding="utf-8")
        if args.record:
            (HERE / "yara-window-baseline.json").write_text(text, encoding="utf-8")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as err:
        print(f"YARA window test failed: {err}", file=sys.stderr)
        sys.exit(2)
