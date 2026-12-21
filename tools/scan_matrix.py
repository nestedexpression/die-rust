#!/usr/bin/env python3
"""Compare optional DiE console modes across all 28 primary inert fixtures.
Uses the original console and a frozen Rust binary. It never runs a fixture.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import exact_cli as contract  # noqa: E402
import parity as source  # noqa: E402

LAYOUTS = {"text": [], "json": ["--json"], "xml": ["--xml"], "csv": ["--csv"], "tsv": ["--tsv"]}
MODES = {
    "info": {k: ["--info", *v] for k, v in LAYOUTS.items()},
    "detection": {"xml": ["--xml"], "csv": ["--csv"], "tsv": ["--tsv"], "plaintext": ["-p"]},
    "verbose": {"verbose": ["--verbose", "--json"]},
    "heuristic": {"heuristic": ["--heuristicscan", "--json"]},
    "deep": {"deep": ["--deepscan", "--json"]},
}


def check(args):
    source.verify_source(source.SOURCE)
    reference = json.loads(contract.BASELINE.read_text(encoding="utf-8"))
    digest = source.sha(json.dumps(reference, sort_keys=True, separators=(",", ":")).encode())
    if digest != contract.GOLDEN_DIGEST:
        raise ValueError(f"Unreviewed fixture set: {digest}")
    files = dict(source.fixtures(source.SOURCE))
    if any(source.sha(data) != reference["fixture_sha256"][name] for name, data in files.items()):
        raise ValueError("Unexpected primary fixture")
    cases = {f"{layout}/{name}": [*contract.DATABASE_ARGS, *flags, name]
             for layout, flags in MODES[args.mode].items() for name in files}
    exe = args.exe.resolve(strict=True)
    data = exe.read_bytes()
    report = {"reference_sha256": source.CLI_EXE_HASH, "candidate_sha256": source.sha(data),
              "mode": args.mode, "cases": {}}
    print(report["candidate_sha256"], args.mode, len(cases), flush=True)
    totals, passes = Counter(), Counter()
    with tempfile.TemporaryDirectory(prefix="die-ref-", dir=source.HERE) as temp:
        base = Path(temp)
        contract.writes(files, base)
        original = source.install_reference(base / "original")
        candidate = base / "candidate" / exe.name
        candidate.parent.mkdir()
        candidate.write_bytes(data)
        del data
        expected = {}
        for case, row in contract.run_cases(original, cases, base, args.timeout, args.jobs):
            if row.get("code") != 0:
                raise ValueError(f"Native reference failed: {case} {row.get('process_error', '')}")
            expected[case] = {"code": 0, "stdout": contract.capture(row["stdout"], base),
                              "stderr": contract.capture(row["stderr"], base)}
        for case, actual in contract.run_cases(candidate, cases, base, args.timeout, args.jobs):
            entry = contract.inspect(expected[case], actual, base, candidate.name)
            report["cases"][case] = entry
            layout = case.split("/")[0]
            totals[layout] += 1
            if entry["exact"]:
                passes[layout] += 1
            else:
                detail = (entry.get("process_error") or entry.get("json_diagnostic") or
                          entry.get("stdout_difference", {}).get("actual") or
                          entry.get("stderr_difference", {}).get("actual") or "exit code")
                entry["expected_stdout"] = expected[case]["stdout"]
                entry["actual_stdout"] = actual.get("stdout", b"").decode("utf-8", "backslashreplace")
                print("DIFF", case, ascii(detail)[:220], flush=True)
    stats = {"exact": sum(passes.values()), "total": len(cases),
             "per_layout": {k: {"exact": passes[k], "total": totals[k]} for k in sorted(totals)}}
    report["summary"] = stats
    source.write_json(source.OUT / ("matrix-" + args.mode + ".json"), report)
    print(json.dumps(stats))
    return int(stats["exact"] != stats["total"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=MODES)
    parser.add_argument("--exe", type=Path, default=source.RUST / "binaryfacet-cli.exe")
    parser.add_argument("--jobs", type=int, default=2, choices=range(1, 5))
    parser.add_argument("--timeout", type=int, default=90)
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Use Windows to compare Windows 4.1.0 CLI bytes")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    return check(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        print(f"scan_matrix: {exc}", file=sys.stderr)
        sys.exit(2)
