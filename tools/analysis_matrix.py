#!/usr/bin/env python3
"""Offline raw-byte parity check for three DiE 4.1.0 file analysis commands.

From the Rust project on Windows:
    cargo build --offline --locked --bin binaryfacet
    python -I -B tools/analysis_matrix.py
    python -I -B tools/analysis_matrix.py --exe target/release/binaryfacet.exe

Requires the original tree and tools/reference/die_win64_4.1.0.zip, with the
hashes pinned in parity.py. No downloads or baseline updates. The reference
scanner and a private snapshot of the specified Rust build are the only
programs launched. No input file is executed. All 28 samples are checked
against parity-baseline.json before either program sees them.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import parity  # noqa: E402

OPERATIONS = {
    "hash": ("--struct", "Hash"),
    "scalar": ("--struct", "Entropy"),
    "regions": ("--entropy",),
}
FORMATS = {"text": (), "json": ("--json",), "xml": ("--xml",),
           "csv": ("--csv",), "tsv": ("--tsv",)}


def invoke(program, args, timeout):
    result = subprocess.run(
        [str(program), "--database", str(parity.SOURCE / "db"), *args],
        cwd=program.parent, env=dict(os.environ, QT_QPA_PLATFORM="offscreen",
                                     BINARYFACET_DATA=str(parity.RUST)),
        stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
        shell=False, creationflags=subprocess.CREATE_NO_WINDOW,
    )
    return result.returncode, result.stdout, result.stderr


def verify(exe, timeout):
    if os.name != "nt":
        raise ValueError("This reference build requires Windows.")
    if not exe.is_file():
        raise ValueError(f"Build the Rust CLI first: {exe}")
    parity.verify_source(parity.SOURCE)
    baseline = json.loads(parity.BASELINE.read_text(encoding="utf-8"))
    if (baseline["reference_exe"], baseline["reference_zip"], baseline["db_digest"]) != (
            parity.CLI_EXE_HASH, parity.CLI_ZIP_HASH, parity.DB_DIGEST):
        raise ValueError("Unexpected baseline provenance")
    fixtures = dict(parity.fixtures(parity.SOURCE))
    if set(fixtures) != set(baseline["fixtures"]):
        raise ValueError("Unexpected fixture set")
    with tempfile.TemporaryDirectory(prefix="analysis-matrix-", dir=parity.HERE) as tmp:
        root = Path(tmp)
        upstream = parity.install_reference(root / "reference")
        rust = root / "binaryfacet.exe"
        binary = exe.read_bytes()
        digest = parity.sha(binary)
        rust.write_bytes(binary)
        del binary
        for name, payload in fixtures.items():
            if Path(name).name != name or parity.sha(payload) != baseline["fixtures"][name]["sha256"]:
                raise ValueError(f"Unexpected fixture: {name}")
            (root / name).write_bytes(payload)

        def compare(name):
            results = Counter()
            differences = []
            for operation, opts in OPERATIONS.items():
                for layout, fmt in FORMATS.items():
                    key = f"{operation}/{layout}"
                    args = (*opts, *fmt, str(root / name))
                    expected = invoke(upstream, args, timeout)
                    if expected[0] != 0:
                        raise ValueError(f"Reference failed: {name} {key} (code {expected[0]})")
                    actual = invoke(rust, args, timeout)
                    results[key] += int(expected == actual)
                    if expected != actual:
                        changed = [label for label, a, b in zip(("exit", "stdout", "stderr"), expected, actual)
                                   if a != b]
                        differences.append(f"{name} {key}: {', '.join(changed)}")
            return results, differences

        counts = Counter()
        mismatches = []
        with ThreadPoolExecutor(max_workers=2) as pool:
            for matches, errors in pool.map(compare, fixtures):
                counts.update(matches)
                mismatches.extend(errors)
    summary = {
        "rust_sha256": digest, "reference_sha256": parity.CLI_EXE_HASH,
        "fixtures": len(fixtures), "total": len(fixtures) * len(OPERATIONS) * len(FORMATS),
        "exact": sum(counts.values()), "exact_per_mode": dict(counts),
        "mismatches": mismatches,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return int(bool(mismatches))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--exe", type=Path, default=parity.RUST / "target/debug/binaryfacet.exe")
    parser.add_argument("--timeout", type=int, default=15, help="seconds allowed per process")
    args = parser.parse_args()
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    try:
        return verify(args.exe.resolve(), args.timeout)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"Analysis verification failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

