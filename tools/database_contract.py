#!/usr/bin/env python3
"""Check exact database export bytes, local import and profiling output.
No networking, installation, or execution of the scanned target. Archive reads
only use the independently hash-verified reference export.
"""
from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import exact_cli as contract  # noqa: E402
import parity as source  # noqa: E402

NATIVE_TAR = "59a827defc85ba381147c29bd77ece8aedf54efe7c63ed569518a81356284a36"
TEST_TREE = (
    "_init", "hello", "hello.js", "root.sg", "README.md", "info.ini", "lib.ext.1.sg", "_debug",
    "Binary/_init", "Binary/a.sg", "Binary/b.SG", "Binary/guide", "Binary/z.js", "Binary/info.txt",
    "Binary/data/_init", "Binary/sub/test.1.sg", "PE/noext", "PE/_init", "PE/main.sg",
    "PE/comment.txt", "Extra/ignored.sg", "_metadata/file.txt", "_metadata/Binary.txt",
    "_metadata/nottext", "_metadata/xyz.sg", "_icons/logo.png",
)


def fixture_files(base):
    for name in TEST_TREE:
        dest = base / "mini" / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(b"// test fixture\n")
    (base / "empty").mkdir()
    (base / "text.txt").write_bytes(dict(source.fixtures(source.SOURCE))["text.txt"])


def load_reference(base):
    program = source.install_reference(base / "reference")
    native = contract.invoke(program, [*contract.DATABASE_ARGS, "--createtar", "reference.tar"], base, 90)
    data = (base / "reference.tar").read_bytes()
    if native["code"] != 0 or source.sha(data) != NATIVE_TAR:
        raise ValueError("Reference export differs from pin")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        members = archive.getmembers()
        if len(members) != 3070 or any(not member.isfile() for member in members):
            raise ValueError("Unexpected original database inventory")
    return program, data


def run(program, base):
    checks = {
        "export": [*contract.DATABASE_ARGS, "--createtar", "supplied.tar"],
        "export-mini": ["-D", "mini", "--createtar", "mini.tar"],
        "export-empty": ["-D", "empty", "--createtar", "empty.tar"],
        "missing-output-directory": [*contract.DATABASE_ARGS, "--createtar", "missing/out.tar"],
        "missing-source": ["-D", "MISSING", "--createtar", "missing-source.tar"],
        "import-inventory": ["-D", "reference.tar", "--showdatabase"],
        "import-json": ["-D", "reference.tar", "-j", "text.txt"],
        "profiling-text": [*contract.DATABASE_ARGS, "--profiling", "text.txt"],
        "profiling-json": [*contract.DATABASE_ARGS, "--profiling", "-j", "text.txt"],
    }
    results = {}
    for key, args in checks.items():
        row = contract.invoke(program, args, base, 90)
        if "--createtar" in args:
            path = base / args[-1]
            row["archive"] = source.sha(path.read_bytes()) if path.is_file() else None
        results[key] = row
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, default=source.RUST / "binaryfacet-cli.exe")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Exact Windows CLI contract requires Windows.")
    source.verify_source(source.SOURCE)
    executable = args.exe.resolve(strict=True)
    data = executable.read_bytes()
    report = {"candidate_sha256": source.sha(data), "reference_exe": source.CLI_EXE_HASH,
              "native_export_sha256": NATIVE_TAR, "cases": {}}
    with tempfile.TemporaryDirectory(prefix="die-ref-", dir=source.HERE) as temp:
        base = Path(temp)
        fixture_files(base)
        native, export = load_reference(base)
        expected = run(native, base)
        if expected["export"]["archive"] != NATIVE_TAR:
            raise ValueError("Reference export is not reproducible")
    with tempfile.TemporaryDirectory(prefix="die-ref-", dir=source.HERE) as temp:
        base = Path(temp)
        fixture_files(base)
        rust = base / executable.name
        rust.write_bytes(data)
        del data
        (base / "reference.tar").write_bytes(export)
        actual = run(rust, base)
    for name, row in expected.items():
        observed = actual[name]
        entry = {"exact": row == observed, "exit_equal": row["code"] == observed["code"],
                 "expected_code": row["code"], "actual_code": observed["code"]}
        for channel in ("stdout", "stderr"):
            if row[channel] != observed[channel]:
                entry[channel] = contract.first_difference(row[channel], observed[channel])
        if "archive" in row:
            entry["expected_archive_sha256"] = row["archive"]
            entry["actual_archive_sha256"] = observed["archive"]
        report["cases"][name] = entry
        print(name, "OK" if entry["exact"] else "DIFF", flush=True)
    stats = {"exact": sum(r["exact"] for r in report["cases"].values()), "total": len(expected)}
    report["summary"] = stats
    source.write_json(source.OUT / "database-contract.json", report)
    print(json.dumps(stats))
    return int(stats["exact"] != stats["total"])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        print(f"database_contract: {exc}", file=sys.stderr)
        sys.exit(2)
