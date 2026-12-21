#!/usr/bin/env python3
"""Compare fresh-process DiE-JS scanning on Windows; never execute sample files.

Run with Python 3.10+ and explicit paths to a trusted BinaryFacet CLI and
the official DiE 4.1.0 Windows x64 ZIP. Only the pinned ZIP and CLI hashes
are accepted. Optional --source points to the pinned Detect-It-Easy data
tree for two non-generated illustration files. No downloads or installation.

python -I -B tools/signature_paired_bench.py --exe PATH --reference-zip PATH \
    --source PATH --repeat 5 --label release
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "target" / "signature-bench"
DB = ROOT / "db"
sys.path.insert(0, str(ROOT / "tools"))
import parity  # noqa: E402
from bench_resources import machine, process_metrics  # noqa: E402
from check_public_source import RULE_DIGEST  # noqa: E402

CASES = {
    "info_pe32": ["-ij", "pe32.bin"],  # metadata only; not a signature scan
    "text": ["-j", "text.txt"],
    "pe32": ["-j", "pe32.bin"],
    "elf64": ["-j", "elf64.bin"],
    "png": ["-j", "png.png"],
    "nested": ["-Aj", "nested.zip"],
    "batch6": ["-j", "text.txt", "pe32.bin", "elf64.bin", "png.png", "photo.jpg", "archive.zip"],
    "binary6": ["-j", "text.txt", "document.rtf", "utf16.txt", "sample.xml", "data.json", "gif.gif"],
}
WITH_IMAGES = {"png", "batch6", "nested"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify_db():
    blobs = {}
    for path in parity.files_in(DB):
        blobs[path.relative_to(DB).as_posix()] = sha(path.read_bytes())
    digest = sha("".join(f"{h}  {p}\n" for p, h in sorted(blobs.items())).encode())
    if digest != RULE_DIGEST:
        raise ValueError(f"Expected the unmodified public signature database, got {digest}")


def inputs(cases, source):
    """Match the pinned oracle inputs, not bytes supplied by a scanner."""
    expected = json.loads((ROOT / "tools/parity-baseline.json").read_bytes())["fixtures"]
    names = {name for case in cases for name in CASES[case][1:]}
    if source is not None:
        values = dict(parity.fixtures(source))
        if "nested.zip" in names:
            content = io.BytesIO()
            with zipfile.ZipFile(content, "w") as archive:
                for name in ("png.png", "archive.zip", "pe32.bin", "photo.jpg"):
                    entry = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
                    entry.create_system = 0
                    archive.writestr(entry, values[name])
            values["nested.zip"] = content.getvalue()
            hashes = json.loads((ROOT / "tools/exact-cli-baseline.json").read_bytes())["fixture_sha256"]
            expected["nested.zip"] = {"sha256": hashes["nested.zip"]}
    else:
        # The first generated fixture does not access the optional images.
        text = next(parity.fixtures(None))[1]
        values = {
            "text.txt": text,
            "pe32.bin": parity.pe(False),
            "elf64.bin": parity.elf(True),
            "document.rtf": b"{\\rtf1\\ansi Test document.\\par}\n",
            "utf16.txt": b"\xff\xfe" + text.decode("ascii").encode("utf-16le"),
            "sample.xml": b'<?xml version="1.0" encoding="UTF-8"?><document><item>OK</item></document>\n',
            "data.json": b'{"language":"rust","purpose":"static analysis"}\n',
            "gif.gif": bytes.fromhex("47494638396101000100800000000000ffffff2c00000000010001000002024401003b"),
        }
    for name in sorted(names):
        if sha(values[name]) != expected[name]["sha256"]:
            raise ValueError(f"Fixture changed: {name}")
    return {name: values[name] for name in sorted(names)}


def reference(archive, dest):
    raw = archive.read_bytes()
    if sha(raw) != parity.CLI_ZIP_HASH:
        raise ValueError("Reference archive mismatch; refusing to run it")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for entry in z.infolist():
            if not re.fullmatch(r"diec\.exe|[A-Za-z0-9_]+\.dll|platforms/q(?:offscreen|windows)\.dll|portable|LICENSE\.txt",
                                entry.filename):
                continue
            dst = dest / entry.filename
            dst.parent.mkdir(exist_ok=True, parents=True)
            with dst.open("xb") as f:
                f.write(z.read(entry))
    exe = dest / "diec.exe"
    if sha(exe.read_bytes()) != parity.CLI_EXE_HASH:
        raise ValueError("Pinned CLI mismatch")
    return exe


def run(exe, argv, cwd, env, timed):
    if timed:
        t0 = time.perf_counter_ns()
    with subprocess.Popen([exe.name, *argv], executable=str(exe), cwd=cwd, env=env, shell=False,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          creationflags=subprocess.CREATE_NO_WINDOW) as child:
        try:
            stdout, stderr = child.communicate(timeout=90)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            raise
        metrics = {}
        if timed:
            metrics["wall_ms"] = round((time.perf_counter_ns() - t0) / 1e6, 3)
            metrics.update(process_metrics(child))
        metrics.update(exit=child.returncode, stdout_sha256=sha(stdout), stderr_sha256=sha(stderr),
                       stdout_bytes=len(stdout), stderr_bytes=len(stderr))
        return (child.returncode, stdout, stderr), metrics


def stats(samples):
    wall = [r["wall_ms"] for r in samples]
    return {
        "median_ms": round(statistics.median(wall), 3),
        "median_cpu_ms": round(statistics.median(r["cpu_ms"] for r in samples), 3),
        "median_peak_working_set_bytes": statistics.median(r["peak_working_set_bytes"] for r in samples),
        "min_ms": min(wall), "max_ms": max(wall),
        "exact": sum(r["exact"] for r in samples),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", required=True, help="Short alphanumeric output label")
    parser.add_argument("--exe", required=True, type=Path, help="Trusted baseline BinaryFacet CLI")
    parser.add_argument("--candidate", type=Path, help="Optional second trusted BinaryFacet build")
    parser.add_argument("--reference-zip", type=Path, required=True)
    parser.add_argument("--source", type=Path, help="Optional pinned Detect-It-Easy tree with docs/ images")
    parser.add_argument("--case", action="append", choices=CASES)
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--untimed", action="store_true", help="Preflight equivalence only")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Windows x64 benchmark")
    if not re.fullmatch(r"[a-zA-Z0-9]{1,48}", args.label) or not 1 <= args.repeat <= 30:
        parser.error("Use a short alphanumeric label and 1 to 30 repetitions")
    cases = list(dict.fromkeys(args.case or [k for k in CASES if args.source or k not in WITH_IMAGES]))
    if not args.source and WITH_IMAGES.intersection(cases):
        parser.error("PNG, nested, and mixed batches require --source")
    verify_db()
    fixtures = inputs(cases, args.source)
    OUT.mkdir(parents=True, exist_ok=True)
    dest = OUT / (args.label + ".json")
    if dest.exists():
        parser.error("Output already exists; choose a fresh label")
    report = {
        "schema": 1, "suite": "signature-paired", "machine": machine(), "complete": False,
        "scope": "Windows fresh process, redirected pipes. No page-cache flush. One untimed warmup per case and executable, then rotating launch order.",
        "v3_digest": RULE_DIGEST, "pinned_reference_zip": parity.CLI_ZIP_HASH,
        "repetitions": 0 if args.untimed else args.repeat,
        "fixtures": {k: {"sha256": sha(v), "bytes": len(v)} for k, v in fixtures.items()},
        "binaries": {}, "cases": {},
    }
    matched = True
    with tempfile.TemporaryDirectory(dir=OUT, prefix="work-") as tmp:
        base = Path(tmp)
        wd = base / "fixtures"
        wd.mkdir()
        for name, data in fixtures.items():
            (wd / name).write_bytes(data)
        env = dict(os.environ, BINARYFACET_DATA=str(ROOT), QT_QPA_PLATFORM="offscreen")
        for key in ["APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "USERPROFILE"]:
            folder = base / key
            folder.mkdir()
            env[key] = str(folder)
        executables = {"die": reference(args.reference_zip, base / "reference")}
        for key, path in [("baseline", args.exe), ("candidate", args.candidate)]:
            if path is not None:
                snapshot = base / key / "binaryfacet-cli.exe"
                snapshot.parent.mkdir()
                shutil.copyfile(path.resolve(strict=True), snapshot)
                executables[key] = snapshot
        report["binaries"] = {k: sha(p.read_bytes()) for k, p in executables.items()}
        if len(set(report["binaries"].values())) != len(executables):
            raise ValueError("Duplicate snapshots cannot demonstrate a change")
        print("snapshots", report["binaries"], flush=True)
        for case in cases:
            argv = ["-D", str(DB), *CASES[case]]
            entry = {"args": ["-D", "<V3>", *CASES[case]], "preflight": {},
                     "samples": {k: [] for k in executables}}
            report["cases"][case] = entry
            expected = None
            for key, exe in executables.items():
                raw, metrics = run(exe, argv, wd, env, False)
                if expected is None:
                    expected = raw
                    if raw[0] != 0 or not raw[1] or raw[2]:
                        raise ValueError(f"{case}: reference did not produce a clean successful result")
                metrics["exact"] = raw == expected
                matched &= metrics["exact"]
                entry["preflight"][key] = metrics
            print("preflight", case, {k: d["exact"] for k, d in entry["preflight"].items()}, flush=True)
            if args.untimed or not all(d["exact"] for d in entry["preflight"].values()):
                continue
            sequence = list(executables)
            for i in range(args.repeat):
                shift = i % len(sequence)
                for key in sequence[shift:] + sequence[:shift]:
                    raw, metrics = run(executables[key], argv, wd, env, True)
                    metrics["exact"] = raw == expected
                    matched &= metrics["exact"]
                    entry["samples"][key].append(metrics)
            entry["summary"] = {k: stats(v) for k, v in entry["samples"].items()}
            print(case, entry["summary"], flush=True)
            dest.write_text(json.dumps(report, indent=2) + "\n", "utf8")
        verify_db()
    report.update(complete=True, all_exact=matched)
    dest.write_text(json.dumps(report, indent=2) + "\n", "utf8")
    print(dest.relative_to(ROOT))
    return 0 if matched else 1


if __name__ == "__main__":
    raise SystemExit(main())
