#!/usr/bin/env python3
"""Audit the Beta package separately from the supplied signature source.

'rules' reads and compares resource bytes without extracting or running code.
'defaults' additionally checks default (no -D, no BINARYFACET_DATA) behavior
against the verified official CLI with both resource snapshots. No fixture is run.
"""
from __future__ import annotations

import argparse
from collections import Counter
import io
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import exact_cli as contract  # noqa: E402
import parity as source  # noqa: E402

ROOTS = ("db", "db_custom", "yara_rules")
PIN = source.HERE / "reference" / "die_win64_4.1.0.zip"


def shipped_resources():
    data = PIN.read_bytes()
    if source.sha(data) != source.CLI_ZIP_HASH:
        raise ValueError("Reference archive changed; not continuing")
    files = {}
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for info in archive.infolist():
            name = info.filename
            parts = PurePosixPath(name).parts
            if info.is_dir() or not parts or parts[0] not in ROOTS:
                continue
            if (name != "/".join(parts) or ".." in parts or "\\" in name
                    or ":" in name or name in files):
                raise ValueError("Unexpected resource member")
            files[name] = archive.read(info)
    return files


def database(base):
    return {p.relative_to(base).as_posix(): p.read_bytes()
            for tree in ROOTS for p in source.files_in(base / tree)}


def stock_rules(package):
    """Match the entire independent GUI beta profile, including info.ini."""
    folder = source.RUST / "yara_rules_4.1.0"
    expected = {name.split("/", 1)[1]: source.sha(data) for name, data in package.items()
                if name.startswith("yara_rules/")}
    actual = {p.relative_to(folder).as_posix(): source.sha(p.read_bytes())
              for p in source.files_in(folder)}
    differences = sorted(name for name in set(actual) | set(expected)
                         if actual.get(name) != expected.get(name))
    print("Stock beta profile:", len(expected) - len(set(expected) & set(differences)),
          "of", len(expected), "matched;", len(differences), "differences", flush=True)
    return {"expected": expected, "actual": actual, "different_paths": differences}


def rules(supplied, package):
    counts = {root: Counter() for root in ROOTS}
    differences = {}
    for key in sorted(set(supplied) | set(package)):
        left, right = supplied.get(key), package.get(key)
        if left is None:
            status = "beta_only"
        elif right is None:
            status = "supplied_only"
        elif left == right:
            status = "identical"
        elif left.replace(b"\r\n", b"\n") == right.replace(b"\r\n", b"\n"):
            status = "different_line_endings"
        else:
            status = "substantive_difference"
        counts[key.split("/")[0]][status] += 1
        if status not in ("identical", "different_line_endings"):
            differences[key] = {"status": status, "supplied": None if left is None else source.sha(left),
                                "beta": None if right is None else source.sha(right)}
    summary = {"supplied_commit": source.DB_REV, "supplied_digest": source.DB_DIGEST,
               "beta_zip": source.CLI_ZIP_HASH, "counts": counts, "file_differences": differences,
               "stock_yara": stock_rules(package)}
    source.write_json(source.OUT / "beta-rule-delta.json", summary)
    print(json.dumps(counts, sort_keys=True))
    return summary


def unpack_cli(destination, resources):
    exe = source.install_reference(destination)
    copy_database(destination, resources)
    return exe


def copy_database(destination, resources):
    for name, data in resources.items():
        if not name.startswith(("db/", "db_custom/")):
            continue
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as f:
            f.write(data)


def invoke(exe, args, base):
    env = dict(os.environ, QT_QPA_PLATFORM="offscreen")
    env.pop("BINARYFACET_DATA", None)
    process = subprocess.run([exe.name, *args], executable=str(exe), cwd=base,
                             env=env, shell=False, stdin=subprocess.DEVNULL,
                             capture_output=True, timeout=90,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return {"code": process.returncode, "stdout": process.stdout, "stderr": process.stderr}


def defaults(supplied, package, candidate):
    fixtures, _ = contract.inputs()
    runtime = database(source.RUST)
    for folder in ("db/", "db_custom/"):
        original = {k: v for k, v in supplied.items() if k.startswith(folder)}
        deployed = {k: v for k, v in runtime.items() if k.startswith(folder)}
        if original != deployed:
            raise ValueError(f"{folder} differs from verified source; refusing to run scripts")
    content = candidate.read_bytes()
    report = {"candidate_sha256": source.sha(content), "reference_exe": source.CLI_EXE_HASH,
              "reference_zip": source.CLI_ZIP_HASH, "source_db": source.DB_REV, "cases": {}}
    probes = {
        "showdatabase": ["--showdatabase"], "text": ["text.txt"],
        "jpeg-json": ["-j", "photo.jpg"], "png-json": ["-j", "png.png"],
        "pe": ["--json", "pe32.bin"], "elf": ["--json", "elf64.bin"],
        "empty": ["--json", "empty.dat"], "archive": ["-j", "archive.zip"],
        "multiple": ["text.txt", "png.png"], "nested": ["-Aj", "nested.zip"],
        "verbose": ["-b", "archive.zip"], "csv": ["-c", "text.txt"],
    }
    with tempfile.TemporaryDirectory(prefix="die-ref-", dir=source.HERE) as temp:
        base = Path(temp)
        contract.writes(fixtures, base)
        candidate_exe = base / "candidate" / candidate.name
        candidate_exe.parent.mkdir()
        candidate_exe.write_bytes(content)
        del content
        copy_database(candidate_exe.parent, runtime)
        native = unpack_cli(base / "beta", package)
        native_master = unpack_cli(base / "supplied", supplied)
        for key, args in probes.items():
            output = {label: invoke(exe, args, base) for label, exe in (
                ("beta", native), ("supplied", native_master), ("candidate", candidate_exe))}
            if output["beta"]["code"] or output["supplied"]["code"]:
                raise ValueError(f"Native default database did not load at {key}")
            row = {
                "args": args,
                "same_native_behavior_on_both_databases": output["beta"] == output["supplied"],
                "matches_native_beta": output["candidate"] == output["beta"],
                "matches_native_supplied": output["candidate"] == output["supplied"],
                "streams": {k: {"code": v["code"],
                            **{s: contract.capture(v[s], base) for s in ("stdout", "stderr")}}
                            for k, v in output.items()},
            }
            report["cases"][key] = row
            print(f"{key}: supplied={row['matches_native_supplied']} beta={row['matches_native_beta']}", flush=True)
    stats = {k: sum(row[k] for row in report["cases"].values()) for k in (
        "matches_native_supplied", "matches_native_beta", "same_native_behavior_on_both_databases")}
    stats["total"] = len(probes)
    report["summary"] = stats
    source.write_json(source.OUT / "package-defaults.json", report)
    print(json.dumps(stats))
    return int(any(stats[k] != len(probes) for k in ("matches_native_supplied", "matches_native_beta")))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("rules", "defaults"))
    parser.add_argument("--exe", type=Path, default=source.RUST / "binaryfacet-cli.exe")
    args = parser.parse_args()
    source.verify_source(source.SOURCE)
    original, package = database(source.SOURCE), shipped_resources()
    result = rules(original, package)
    if result["stock_yara"]["different_paths"]:
        print("Stock YARA paths differ:", result["stock_yara"]["different_paths"], file=sys.stderr)
        return 1
    if args.action == "rules":
        return 0
    if os.name != "nt":
        parser.error("The no-override launch test requires Windows.")
    return defaults(original, package, args.exe.resolve(strict=True))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        print(f"package_audit: {exc}", file=sys.stderr)
        sys.exit(2)
