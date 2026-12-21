#!/usr/bin/env python3
"""Measure a fresh CLI process with the unmodified supplied YARA profile.

The optional --compare-source checks invalidation by appending only a
comment to a temporary copy. It compares all returned YARA match records.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
RUST = HERE.parent


def run(cli, rules, root):
    args = [cli, "--json", "--no-signatures", "--no-analysis", "--check-yara",
            "--yara-rules", rules, "--", "one.txt", "two.txt"]
    start = time.perf_counter_ns()
    run = subprocess.run(args, cwd=root, check=True, capture_output=True, timeout=180)
    elapsed = (time.perf_counter_ns() - start) // 1000
    values = json.loads(run.stdout)
    assert len(values) == 2 and b"10045 YARA rules compiled" in run.stderr
    assert b"358 nonfatal YARA compiler warnings" in run.stderr
    hits = [v["yara"] for v in values]
    assert any(hit["id"] == "Big_Numbers0" for hit in hits[0])
    digest = hashlib.sha256(json.dumps(hits, sort_keys=True).encode()).hexdigest()
    return elapsed, digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, default=RUST / "target/release/binaryfacet.exe")
    parser.add_argument("--compare-source", action="store_true")
    parser.add_argument("--runs", type=int, default=5)
    options = parser.parse_args()
    assert 1 <= options.runs <= 25
    data = RUST / "yara_rules"
    files = sorted(data.glob("*.yar"))
    trusted = json.loads((HERE / "yara-window-baseline.json").read_bytes())["profiles"]["supplied"]["sources"]
    assert {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in files} == trusted
    with tempfile.TemporaryDirectory(prefix="yara-time-") as tmp:
        root = Path(tmp)
        cli = root / "binaryfacet.exe"
        shutil.copyfile(options.exe, cli)
        (root / "one.txt").write_bytes(b"0123456789abcdef0123")
        (root / "two.txt").write_bytes(b"Read-only data. Ordinary text in a file.")
        paths = {"supplied": data}
        if options.compare_source:
            edited = root / "source-mode"
            edited.mkdir()
            for f in files:
                shutil.copyfile(f, edited / f.name)
            with (edited / files[0].name).open("ab") as out:
                out.write(b"\n// local timing comparison\n")
            paths["comment_edit"] = edited
        samples = {k: [] for k in paths}
        digests = set()
        for i in range(options.runs):
            order = list(paths) if i % 2 == 0 else list(reversed(paths))
            for key in order:
                elapsed, digest = run(cli, paths[key], root)
                digests.add(digest)
                samples[key].append(elapsed)
        assert len(digests) == 1
        print(json.dumps({"sha256": digests.pop(), "binary_bytes": cli.stat().st_size,
                          "binary_sha256": hashlib.sha256(cli.read_bytes()).hexdigest(),
                          "times_us": samples,
                          "median_us": {k:statistics.median(v) for k,v in samples.items()}},
                         sort_keys=True))


if __name__ == "__main__":
    main()
