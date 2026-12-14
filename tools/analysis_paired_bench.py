#!/usr/bin/env python3
"""Windows CLI analysis benchmark using only generated inert inputs.

Each implementation gets a fresh process for every measurement. Verify the
pinned 4.1.0 console and all returned bytes before accepting any timing.
This measures startup, reading, requested computation, JSON output and exit
together. It is not a GUI, signature-scan or algorithm-only benchmark.
The warmed file cache is not purged and process priorities are unchanged.
Run only a trusted local BinaryFacet release build. Do not run builds or
other benchmarks at the same time.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "tools"))

from bench_resources import machine, process_metrics
import parity
import performance as perf


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference-zip", type=Path, required=True, help="Local official Windows x64 DiE 4.1.0 ZIP; SHA-256 verified before extraction")
    parser.add_argument("--exe", type=Path, required=True, help="Trusted local release BinaryFacet command-line EXE")
    parser.add_argument("--sha256", help="Optional expected SHA-256 of the supplied BinaryFacet CLI")
    parser.add_argument("--phase", default="release", help="Short label for the run")
    parser.add_argument("--output", type=Path, required=True, help="New local JSON file; existing files are not overwritten")
    parser.add_argument("--repeat", type=int, default=8, help="Number of timed pairs per fixture after one warm-up pair")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Windows required for process accounting")
    if not (2 <= args.repeat <= 30) or args.repeat % 2:
        parser.error("--repeat must be even and between 2 and 30")
    if not args.phase.isalnum() or len(args.phase) > 32:
        parser.error("--phase must be alphanumeric, up to 32 characters")
    if args.output.exists() or not args.output.parent.is_dir():
        parser.error("Choose a new --output file in an existing directory")
    return args


CASES = {
    "pe32_info": ("-ij", "pe32.bin"),
    "pe64_info": ("-ij", "pe64.bin"),
    "elf64_info": ("-ij", "elf64.bin"),
    "pattern32_info": ("-ij", "pattern32.dat"),
    "pattern1_entropy": ("-ej", "pattern1.dat"),
    "pattern32_entropy": ("-ej", "pattern32.dat"),
    "zero32_entropy": ("-ej", "zero32.dat"),
    "varied32_entropy": ("-ej", "varied32.dat"),
    "pattern1_hash": ("-jS", "Hash", "pattern1.dat"),
    "pattern32_hash": ("-jS", "Hash", "pattern32.dat"),
    "pattern1_sha256": ("-jS", "Hash#SHA256", "pattern1.dat"),
    "pattern32_sha256": ("-jS", "Hash#SHA256", "pattern32.dat"),
}


def fixtures():
    return {
        "pe32.bin": parity.pe(False),
        "pe64.bin": parity.pe(True),
        "elf64.bin": parity.elf(True),
        "pattern1.dat": bytes(range(256)) * 4096,
        "pattern32.dat": bytes(range(256)) * 131072,
        "zero32.dat": bytes(32 * 1024 * 1024),
        "varied32.dat": hashlib.shake_256(b"BinaryFacet inert timing corpus v1").digest(32 * 1024 * 1024),
    }


def environment(base):
    env = dict(os.environ, BINARYFACET_DATA=str(root), QT_QPA_PLATFORM="offscreen")
    for key in ["APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "USERPROFILE"]:
        (base / key).mkdir()
        env[key] = str(base / key)
    return env


def prepare(base, args):
    # Reuse the pinned allow-list extractor, which checks both the archive
    # and CLI digest. Isolate the temporary reference location to this call.
    archive = args.reference_zip.read_bytes()
    if parity.sha(archive) != parity.CLI_ZIP_HASH:
        raise ValueError("Reference archive is not the pinned Windows 4.1.0 release")
    (base / "reference").mkdir()
    with (base / "reference" / "die_win64_4.1.0.zip").open("xb") as f:
        f.write(archive)
    previous = parity.HERE
    try:
        parity.HERE = base
        original = parity.install_reference(base / "qt")
    finally:
        parity.HERE = previous
    candidate, _ = perf.snapshot(args.exe, base / "rust", args.sha256 and args.sha256.lower())
    return {"die": original, "binaryfacet": candidate}


def run(exe, argv, base, env):
    start = time.perf_counter_ns()
    with subprocess.Popen(
        [exe.name, *argv], executable=str(exe), cwd=base, env=env, shell=False,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        creationflags=subprocess.CREATE_NO_WINDOW,
    ) as proc:
        try:
            out, err = proc.communicate(timeout=120)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise
        wall = (time.perf_counter_ns() - start) / 1e6
        stats = process_metrics(proc)
        stats.update(
            wall_ms=wall, exit=proc.returncode, stdout_sha256=parity.sha(out),
            stderr_sha256=parity.sha(err), stdout_bytes=len(out),
        )
        return (proc.returncode, out, err), stats


def validate(raw, opts, data):
    if raw[0] or raw[2] or not raw[1]:
        return False
    parsed = json.loads(raw[1])
    if "-ij" in opts:
        return parsed["data"]["Info"]["Size"] == str(len(data))
    if "-ej" in opts:
        return parsed["records"][0]["size"] == len(data) and 0 <= parsed["total"] <= 8
    if "-jS" in opts:
        hashes = parsed["data"]["Hash"]
        return (hashes["SHA256"] == hashlib.sha256(data).hexdigest()
                and len(hashes) == (1 if "#" in opts[1] else 7))
    return False


def summarize(runs):
    out = {}
    for key in ("wall_ms", "cpu_ms", "kernel_ms", "user_ms", "peak_working_set_bytes",
                "peak_commit_bytes", "page_faults"):
        values = [r[key] for r in runs]
        median = statistics.median(values)
        out["median_" + key] = median
        if key == "wall_ms":
            out["mad_wall_ms"] = statistics.median(abs(x - median) for x in values)
            out["min_wall_ms"] = min(values)
            out["max_wall_ms"] = max(values)
    return out


def measure_case(index, name, opts, sample, exes, base, env, trials):
    argv = ("-D", str(root / "db"), *opts)
    expected, _ = run(exes["die"], argv, base, env)
    actual, _ = run(exes["binaryfacet"], argv, base, env)
    if actual != expected or not validate(expected, opts, sample):
        raise RuntimeError("Warm-up output validation failed: " + name)
    case = {
        "args_after_database": opts, "orders": [], "runs": {k: [] for k in exes},
        "expected": {
            "exit": expected[0], "stdout_sha256": parity.sha(expected[1]),
            "stderr_sha256": parity.sha(expected[2]),
        },
    }
    for i in range(trials):
        order = list(exes)
        if (index + i) % 2:
            order.reverse()
        case["orders"].append(order)
        for label in order:
            raw, stats = run(exes[label], argv, base, env)
            stats["exact"] = raw == expected
            if not stats["exact"]:
                raise RuntimeError(f"{name} {label} pair {i + 1}: nonidentical output")
            case["runs"][label].append(stats)
    totals = {label: summarize(rows) for label, rows in case["runs"].items()}
    case["summary"] = totals
    qt, bf = totals["die"], totals["binaryfacet"]
    case["ratio_die_over_binaryfacet"] = qt["median_wall_ms"] / bf["median_wall_ms"]
    case["binaryfacet_wins"] = sum(
        a["wall_ms"] > b["wall_ms"]
        for a, b in zip(case["runs"]["die"], case["runs"]["binaryfacet"])
    )
    print(f"{name:20s} {qt['median_wall_ms']:8.3f} {bf['median_wall_ms']:8.3f} ms  "
          f"{case['ratio_die_over_binaryfacet']:6.2f}x  {case['binaryfacet_wins']}/{trials} wins",
          flush=True)
    return case


def main():
    args = parse_args()
    inputs = fixtures()
    stage = root / "target"
    stage.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="analysis-fixture-", dir=stage) as temp:
        base = Path(temp).resolve()
        exes = prepare(base, args)
        env = environment(base)
        for name, data in inputs.items():
            (base / name).write_bytes(data)
        report = {
            "schema": 1, "phase": args.phase,
            "suite": "analysis-only; fresh process, file read, calculation, JSON output, exit, warm cache",
            "trials": args.repeat, "warmups": 1,
            "time_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "machine": machine(), "archive_sha256": parity.CLI_ZIP_HASH,
            "binaries": {k: parity.sha(v.read_bytes()) for k, v in exes.items()},
            "inputs": {k: {"bytes": len(v), "sha256": parity.sha(v)} for k, v in inputs.items()},
            "cwd": "temporary private fixture folder; both pass -D <same db>",
            "cases": {}, "completed": False, "all_exact": True,
        }
        print("start", args.phase, report["binaries"], report["machine"], flush=True)
        for index, (name, opts) in enumerate(CASES.items()):
            report["cases"][name] = measure_case(index, name, opts, inputs[opts[-1]], exes,
                                                  base, env, args.repeat)
        report["completed"] = True
        report["completed_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with args.output.open("x", encoding="utf-8", newline="\n") as fp:
        json.dump(report, fp, indent=2, sort_keys=True)
        fp.write("\n")
    print(args.output.name, len(CASES) * args.repeat, "exact pairs")


if __name__ == "__main__":
    main()
