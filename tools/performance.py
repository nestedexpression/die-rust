#!/usr/bin/env python3
"""Windows end-to-end console timings, guarded by exact native byte checks.

A new process is launched for each sample; the batch case times several
scans sharing one process. No sample target is executed. Do not mix this
test with profiling-instrumented builds or infer statistical significance
from a small sample. No cache purge or process priority changes.
"""
from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import exact_cli as contract  # noqa: E402
import parity as source  # noqa: E402

ROOT = source.OUT / "bench"
PREVIOUS = ROOT / "previous" / "binaryfacet-cli.exe"
PREVIOUS_SHA = "5fba511a4cac66e32fc02937ee8b40e514fe90f8b3695e1d0682a628dc8c7688"
CASES = {
    "text": ("--json", "text.txt"),
    "pe32": ("--json", "pe32.bin"),
    "elf64": ("--json", "elf64.bin"),
    "png": ("--json", "png.png"),
    "nested": ("-Aj", "nested.zip"),
    "batch6": ("-j", "text.txt", "pe32.bin", "elf64.bin", "png.png", "photo.jpg", "archive.zip"),
    "pe32_info": ("-ij", "pe32.bin"),
    "hash1m": ("-jS", "Hash", "pattern.dat"),
    "entropy1m": ("-ej", "pattern.dat"),
}


def timing_api():
    func = ctypes.WinDLL("kernel32", use_last_error=True).GetProcessTimes
    func.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(ctypes.c_uint64)] * 4
    func.restype = wintypes.BOOL
    return func


def snapshot(executable, destination, pinned=None):
    raw = executable.resolve(strict=True).read_bytes()
    digest = source.sha(raw)
    if pinned and pinned != digest:
        raise ValueError(f"{executable.name}: expected {pinned}, got {digest}")
    destination.mkdir(parents=True, exist_ok=True)
    file = destination / executable.name
    with file.open("xb") as f:
        f.write(raw)
    return file, digest


def measure(api, exe, args, folder, env, timeout):
    start = time.perf_counter_ns()
    with subprocess.Popen([exe.name, *args], executable=str(exe), cwd=folder, env=env, shell=False,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as proc:
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise
        elapsed = (time.perf_counter_ns() - start) / 1e6
        values = [ctypes.c_uint64() for _ in range(4)]
        ok = api(int(proc._handle), *(ctypes.byref(v) for v in values))
        if not ok:
            raise OSError("Could not read child CPU counters")
        cpu = (values[2].value + values[3].value) / 1e4
        return (proc.returncode, stdout, stderr), {
            "wall_ms": round(elapsed, 3), "cpu_ms": round(cpu, 3),
            "exit": proc.returncode, "stdout_sha256": source.sha(stdout),
            "stderr_sha256": source.sha(stderr), "stdout_bytes": len(stdout),
        }


def aggregate(samples):
    results = {}
    for name, entries in samples.items():
        wall = [item["wall_ms"] for item in entries]
        cpu = [item["cpu_ms"] for item in entries]
        results[name] = {
            "median_wall_ms": round(statistics.median(wall), 3),
            "median_cpu_ms": round(statistics.median(cpu), 3),
            "min_ms": min(wall), "max_ms": max(wall),
            "matched": sum(r["exact"] for r in entries), "total": len(entries),
        }
    if "candidate" in results and "previous" in results:
        results["speedup_vs_previous"] = round(
            results["previous"]["median_wall_ms"] / results["candidate"]["median_wall_ms"], 3)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", required=True, help="Short output label, alphanumeric only")
    parser.add_argument("--exe", type=Path, help="Candidate Windows CLI, apart from the prior build")
    parser.add_argument("--previous", type=Path, default=PREVIOUS)
    parser.add_argument("--skip-previous", action="store_true")
    parser.add_argument("--case", action="append", choices=CASES)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=150)
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Requires Windows and the pinned 4.1.0 ZIP")
    if not (1 <= args.repeat <= 30 and 1 <= args.timeout <= 600):
        parser.error("Use 1–30 repetitions and a 1–600 second timeout")
    if not args.label.isalnum() or len(args.label) > 40:
        parser.error("Invalid label")
    if args.skip_previous and not args.exe:
        parser.error("Provide a candidate, or keep the previous build")
    source.verify_source(source.SOURCE)
    selected = list(dict.fromkeys(args.case or CASES))
    fixtures, _ = contract.inputs()
    fixtures["pattern.dat"] = bytes(range(256)) * 4096
    inputs = {n: fixtures[n] for n in sorted(set(a for k in selected for a in CASES[k] if a in fixtures))}
    report = {"schema": 1, "suite": "console-fresh-process", "repetitions": args.repeat,
              "database_commit": source.DB_REV, "database_digest": source.DB_DIGEST,
              "reference_archive": source.CLI_ZIP_HASH, "binaries": {},
              "inputs": {n: {"sha256": source.sha(v), "bytes": len(v)} for n, v in inputs.items()},
              "cases": {}, "completed": False}
    dest = ROOT / f"timings-{args.label}.json"
    api = timing_api()
    good = True
    with tempfile.TemporaryDirectory(prefix="strata-fixtures-", dir=source.HERE) as temp:
        base = Path(temp)
        cli = source.install_reference(base / "original")
        executables = {"original": cli}
        report["binaries"]["original"] = source.CLI_EXE_HASH
        if not args.skip_previous:
            executables["previous"], report["binaries"]["previous"] = snapshot(
                args.previous, base / "previous", PREVIOUS_SHA)
        if args.exe:
            executables["candidate"], report["binaries"]["candidate"] = snapshot(args.exe, base / "candidate")
        if len(set(report["binaries"].values())) != len(executables):
            raise ValueError("Duplicate candidate and previous build; refusing to score a no-op")
        print("Binaries", json.dumps(report["binaries"]), flush=True)
        for name, data in inputs.items():
            (base / name).write_bytes(data)
        env = dict(os.environ, BINARYFACET_DATA=str(source.RUST), QT_QPA_PLATFORM="offscreen")
        for key in ["APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "USERPROFILE"]:
            (base / key).mkdir()
            env[key] = str(base / key)
        names = list(executables)
        for index, key in enumerate(selected):
            argv = ["-D", str(source.SOURCE / "db"), *CASES[key]]
            samples = {n: [] for n in names}
            observations = []
            reference = None
            for iteration in range(args.repeat):
                shift = (iteration + index) % len(names)
                order = names[shift:] + names[:shift]
                observations.append(order)
                outputs = {}
                for n in order:
                    raw, stats = measure(api, executables[n], argv, base, env, args.timeout)
                    samples[n].append(stats)
                    outputs[n] = raw
                if reference is None:
                    reference = outputs["original"]
                if reference[0] != 0 or not reference[1] or reference[2]:
                    raise ValueError(f"{key}: invalid native result {reference[0]} {reference[2][:256]!r}")
                for n, raw in outputs.items():
                    same = raw == reference
                    stats = samples[n][-1]
                    stats["exact"] = same
                    if not same:
                        good = False
                        for field, a, b in zip(("stdout", "stderr"), reference[1:], raw[1:]):
                            if a != b:
                                stats[field + "_first_difference"] = next(
                                    (i for i, pair in enumerate(zip(a, b)) if pair[0] != pair[1]), min(len(a), len(b)))
                print(key, iteration + 1, " ".join(
                    f"{n}={samples[n][-1]['wall_ms']:.1f}ms" + ("" if samples[n][-1]["exact"] else "!DIFF")
                    for n in order), flush=True)
                report["cases"][key] = {
                    "args_after_database": list(CASES[key]), "orders": observations,
                    "runs": samples, "summary": aggregate(samples),
                }
                source.write_json(dest, report)
        report["completed"] = True
        report["all_exact"] = good
        source.write_json(dest, report)
    print("All measured streams and exit codes identical:", good, flush=True)
    return int(not good)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
        print(f"performance: {error}", file=sys.stderr)
        sys.exit(2)
