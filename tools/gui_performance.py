#!/usr/bin/env python3
"""Measure Windows GUI startup inside non-interactive Windows desktops only.

All programs use temporary profiles and either an empty view or a 1 KiB
read-only PE test document. Visible-client timings use the same OS endpoint
for all builds. GPU-ready timings are reported separately for opt-in Rust
builds because the Qt reference and normal release have no such hook.
"""
from pathlib import Path
import argparse
import json
import statistics
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gui_capture as gui  # noqa: E402
import gui_reference_batch as native  # noqa: E402
import parity as source  # noqa: E402
import performance as cli  # noqa: E402

PRIOR_SHA = "2f8cad18b19602f12b970eb694b52facf8f83cbb24a0fc61b9133682505e29e3"


def read_run(folder, digest, document, expect_frame):
    record = json.loads((folder / "capture.json").read_bytes())
    if record.get("exe_sha256") != digest or record["fixture"] != document:
        raise ValueError(f"{folder.name}: inconsistent executable or fixture")
    if document == "pe32" and record["data_sha256"] != source.sha(gui.fixture("pe32")[1]):
        raise ValueError("Unexpected document")
    client = record["observations"]["main"][0]
    row = {"folder": folder.name, "visible_ms": record["visible_ms"], "dpi": client.get("dpi"),
           "client": client["client"]}
    if client["client"] != [942, 500] or not row["dpi"]:
        raise ValueError(f"{folder.name}: unexpected geometry or missing DPI")
    if expect_frame:
        frame = folder / "native-client.png"
        meta = record["native_frames"][frame.name]
        if source.sha(frame.read_bytes()) != meta["sha256"] or meta["size"] != client["client"]:
            raise ValueError(f"{folder.name}: absent or inconsistent framebuffer")
        row["gpu_ready_ms"] = record["gpu_ready_ms"]
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", required=True, help="Short alphanumeric test label")
    parser.add_argument("--exe", type=Path, help="Candidate Rust GUI, measured in addition to the prior one")
    parser.add_argument("--previous", type=Path, default=cli.PREVIOUS.parent / "BinaryFacet.exe")
    parser.add_argument("--gpu-capture", action="store_true", help="The candidate supports the QA GPU capture feature")
    parser.add_argument("--skip-reference", action="store_true")
    parser.add_argument("--skip-previous", action="store_true")
    parser.add_argument("--repeat", type=int, default=3)
    args = parser.parse_args()
    if not (args.label.isalnum() and len(args.label) <= 24 and 1 <= args.repeat <= 10):
        parser.error("Use a short alphanumeric label and 1 to 10 repetitions")
    if args.skip_previous and not args.exe:
        parser.error("Choose at least one Rust build")
    names = ("empty", "pe32")
    report = {"schema": 1, "completed": False, "cases": {k: {} for k in names},
              "binaries": {}, "summary": {}}
    destination = cli.ROOT / f"gui-{args.label}.json"
    def record(doc, build, suffix, expect_frame=False):
        tag = ("reference" if build == "original" else "rust") + "-" + doc + "-" + suffix
        row = read_run(gui.OUT / tag, report["binaries"][build], doc, expect_frame)
        report["cases"][doc].setdefault(build, []).append(row)
        print(doc, build, row, flush=True)
        source.write_json(destination, report)
    if not args.skip_reference:
        cases = [(doc, args.label + "qt" + str(i), []) for i in range(args.repeat) for doc in names]
        native.run_cases(cases)
        report["binaries"]["original"] = gui.REF_GUI_HASH
        for doc, suffix, _ in cases:
            record(doc, "original", suffix)
    with tempfile.TemporaryDirectory(prefix="strata-fixtures-", dir=source.HERE) as temp:
        stage = Path(temp)
        programs = {}
        if not args.skip_previous:
            programs["previous"], report["binaries"]["previous"] = cli.snapshot(
                args.previous, stage / "old", PRIOR_SHA)
        if args.exe:
            programs["candidate"], report["binaries"]["candidate"] = cli.snapshot(args.exe, stage / "new")
        for i in range(args.repeat):
            for index, doc in enumerate(names):
                order = list(programs)
                if (i + index) % 2:
                    order.reverse()
                for key in order:
                    suffix = args.label + key + str(i)
                    capture = key == "previous" or args.gpu_capture
                    child = [sys.executable, "-I", "-B", str(source.HERE / "gui_capture.py"), "rust", doc,
                             "--run-label", suffix, "--exe", str(programs[key]),
                             "--ready-timeout", "90", "--wait", "0.35" if capture else "2.0"]
                    if capture:
                        child.append("--require-native")
                    subprocess.run(child, cwd=source.RUST, shell=False, stdin=subprocess.DEVNULL,
                                   check=True, timeout=130,
                                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
                    record(doc, key, suffix, capture)
    for name in names:
        stats = report["summary"][name] = {}
        for key, rows in report["cases"][name].items():
            stats[key] = {field: round(statistics.median(r[field] for r in rows), 3)
                          for field in ("visible_ms", "gpu_ready_ms") if field in rows[0]}
        if len({r["dpi"] for rows in report["cases"][name].values() for r in rows}) != 1:
            raise ValueError("Different DPI settings recorded")
    report["completed"] = True
    source.write_json(destination, report)
    print("Medians", json.dumps(report["summary"]))


if __name__ == "__main__":
    main()
