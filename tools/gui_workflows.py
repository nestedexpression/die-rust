#!/usr/bin/env python3
"""Windows private-desktop workflow recorder and raw GUI comparison.

Every case starts with a generated inert document or an empty window.
Only whitelisted in-app interactions are used. The application-specific child
title and expected size must agree before the next test gesture. No file
editing, scans of real user documents, network actions, global input,
desktop switching or runtime dependencies on a reference executable.
See --help for replay options. Exit 0 = full match, 1 = measured differences,
2 = invalid/missing run. Window rectangles alone are not parity.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
sys.path.insert(0, str(HERE))
import gui_compare as pixels  # noqa: E402
import gui_matrix as owners  # noqa: E402

ROOT = "ROOT:942x500"
BIG = "ROOT:1280x720"
PE = "PE:1348x485"
ELF = "ELF:1177x443"
EDITOR = "Signatures:1001x509"
DEBUG = "Debugger:780x720"
COLL = "Collection:683x426"


@dataclass(frozen=True)
class Step:
    name: str
    x: int | str
    y: int | str
    before: str = ROOT
    wait: float = 0.95
    await_frame: bool = False


@dataclass(frozen=True)
class Case:
    group: str
    document: str
    reference: str
    steps: tuple[Step, ...]
    outputs: tuple[str, ...]
    size: str | None = None
    nfd: bool = False


ADV = Step("adv", 837, 78)
ADV_LARGE = Step("adv", 1172, 78, BIG)
FORMAT = Step("open", 25, 201)
DISASM = Step("disasm", 534, 134)
BROWSE = Step("signatures", 46, 442, ROOT, 1.8)
DEBUGGER = Step("debug", 946, 23, EDITOR, 2.2)
NFD = (Step("scan", 369, 154), Step("nfd", 88, 58, "die:366x94"), Step("result", 763, 458))
COFF = (Step("head", 99, 331, PE), Step("date", 332, 136, PE), Step("lower", 330, 214, PE),
        Step("sect", 63, 377, PE), Step("selected", 421, 125, PE), Step("sectionstrings", 336, 247, PE))
PROGRAMS = (Step("programs", 71, 332, ELF), Step("segment", 80, 349, ELF), Step("note", 113, 318, ELF))
# A private desktop has no real cursor. Use two different points on the
# same Continue icon: identical coordinates can suppress WM_MOUSEMOVE.
CONTINUE = (Step("continue", 28, 40, DEBUG, 1.1), Step("finish", 25, 44, DEBUG, 1.0))
STOCK = (ADV, Step("yara", 785, 165, ROOT, 3.8),
         Step("ok1", 442, 77, "Error:500x102"), Step("ok2", 435, 78, "Error:500x102"),
         Step("ok3", 447, 76, "Error:500x102", 2.0), Step("restore", "close", 0, PE, 1.5),
         Step("back", 837, 78, ROOT))
COLLECTION = (Step("collection", 131, 479, ROOT, 1.2), Step("catalog", 18, 294, COLL),
              Step("copy", 18, 349, COLL), Step("files", 20, 182, COLL), Step("kinds", 20, 212, COLL))


def scenario(group, doc, oracle, actions, *, nfd=False):
    return Case(group, doc, oracle, actions, tuple(s.name for s in actions if s.name != "adv"), nfd=nfd)


CASES = {
    **{doc: Case("main", doc, "smallpair", (ADV,), ("main", "adv"))
       for doc in ("empty", "pe32", "elfcomment", "macho")},
    "large": Case("main", "pe32", "largepair", (ADV_LARGE,), ("main", "adv"), size="1280x720"),
    "middle": Case("resize", "pe32", "middlepair",
                   (Step("adv", 919, 79, "ROOT:1024x600"),), ("main", "adv"), size="1024x600"),
    "extra": Case("resize", "pe32", "extrapair",
                  (Step("adv", 1431, 79, "ROOT:1536x900"),), ("main", "adv"), size="1536x900"),
    **{"dis" + doc: scenario("disasm", doc, "disasm", (ADV, DISASM))
       for doc in ("pe32", "elfcomment", "dos")},
    "stock": scenario("recovery", "pe32", "modalreturn", STOCK),
    "debug": scenario("debugger", "pe32", "dbfinish", (BROWSE, DEBUGGER) + CONTINUE),
    "collection": scenario("collection", "pe32", "colloptions", COLLECTION, nfd=True),
    "coff": scenario("structure", "pe32", "inventoryfmt", (ADV, FORMAT) + COFF),
    "programs": scenario("structure", "elfsections", "programfmt", (ADV, FORMAT) + PROGRAMS),
    **{"fmt" + doc: scenario("structure", doc, suffix, (ADV, FORMAT))
       for doc, suffix in (("pe64", "inventoryfmt"), ("dex", "inventoryfmt"),
                           ("macho", "fmt"), ("dos", "inventoryfmt"))},
}


def tag(label, case_key):
    return "probe" + label + case_key


def folders(args, case_key, case):
    left = tag(args.qt_label, case_key) if args.qt_label else case.reference
    return (f"reference-{case.document}-{left}",
            f"rust-{case.document}-{tag(args.label, case_key)}" + ("-nfd" if case.nfd else ""))


def record(args, name, case, exe):
    original = exe is None
    label = tag(args.qt_label if original else args.label, name)
    cmd = [sys.executable, "-I", "-B", str(HERE / "gui_capture.py"),
           "reference" if original else "rust", case.document,
           "--run-label", label, "--ready-timeout", "65", "--wait", "2" if original else "0.85"]
    if case.document != "empty":
        cmd += ["--same-path"]
    if case.size:
        cmd += ["--client", case.size]
    if not original:
        cmd += ["--exe", str(exe), "--require-native", "--child-timeout", "38"]
        if case.nfd:
            cmd += ["--engine", "Nfd"]
        if case.group in ("recovery", "alerts"):
            cmd += ["--legacy-yara"]
        if any(step.x == "filtertext" and step.y == "inert" for step in case.steps):
            cmd += ["--translated-keys"]
    actions = NFD + case.steps if original and case.nfd else case.steps
    for step in actions:
        # Acknowledge native Error alerts with Enter on the Winit desktop,
        # equivalent to Qt's default OK control, avoiding synthetic-cursor
        # edge cases between stacked dialogs. Only the test HWND receives it.
        x, y = step.x, step.y
        if not original and case.group == "alerts" and step.name == "yara":
            x, y = 93, 103  # icon-bearing inspector tree: fourth 18px row
        if not original and case.group == "recovery" and step.name.startswith("ok"):
            x, y = "enter", 0
        cmd += ["--step", f"{step.name}:0:{x}:{y}:{step.wait}",
                "--guard", f"{step.name}:{step.before}"]
        if not original and (step.await_frame or step.name in {
                "signatures", "debug", "continue", "finish", "open", "collection", "disasm", "yara", "ok1", "ok2", "ok3"}):
            cmd += ["--await-child", step.name]
    print("Record", "Qt" if original else "Rust", name, flush=True)
    child = subprocess.run(cmd, cwd=PROJECT, shell=False, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=225,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if child.returncode:
        manifest = pixels.BASE / folders(args, name, case)[int(not original)] / "capture.json"
        if b"Stopped before unexpected window" in child.stdout and manifest.is_file():
            print("  guard stopped before an unexpected control", flush=True)
            return
        raise RuntimeError(f"{name}: {child.stdout[-400:]!r} {child.stderr[-400:]!r}")


def identity(window):
    title = window["title"]
    if title.startswith(("Detect It Easy v4.1.0", "BinaryFacet v0.1.0")):
        title = "ROOT"
    return [title, window["client"], window.get("dpi")]


COLLECTION_BOXES = {
    "catalog": (19, 296), "copy": (19, 349), "all_file_types": (20, 183),
    "all_types": (20, 213), "subdirectories": (224, 51), "log": (330, 51),
    "sse2": (292, 116), "avx2": (348, 116), "unknown": (322, 212),
    "remove_source": (440, 373), "move_first": (559, 373),
}


def collection_state(path):
    # The measured 96 DPI anchors cover only the check-mark interior.
    # An ambiguous mark is unscored, not a pass. These probes cannot
    # establish whether a greyed control is actually enabled.
    meta, rgb = pixels.confirmed(path)
    if meta["size"] != [683, 426]:
        raise ValueError("Unexpected Collection probe dimensions")
    result = {}
    for key, (x, y) in COLLECTION_BOXES.items():
        dark = sum(max(rgb[i:i+3]) < 120 for yy in range(y-5, y+5)
                   for xx in range(x-5, x+5) for i in [3*(683*yy+xx)])
        result[key] = False if dark == 0 else True if 5 <= dark <= 45 else None
    return result


def evaluate(a, b, steps):
    left, right = owners.read(a), owners.read(b)
    if (left["profile"] != "reference" or left["exe_sha256"] != owners.QT
            or right["profile"] != "rust" or left["fixture"] != right["fixture"]
            or left.get("data_sha256") != right.get("data_sha256")):
        raise ValueError(f"{a}/{b}: unverified reference or different input")
    viewport = right.get("viewport", {})
    if any(viewport.get(k) != 1 for k in ("native_pixels_per_point", "pixels_per_point", "zoom_factor")):
        raise ValueError("This comparison expects the measured 1:1 QA viewport")
    path_a, path_b = left.get("shared_test_path"), right.get("shared_test_path")
    same_path = left["fixture"] == "empty" or bool(path_a and path_a == path_b)
    result = {"reference": a, "candidate": b, "reference_sha256": left["exe_sha256"],
              "candidate_sha256": right["exe_sha256"], "fixture": left["fixture"],
              "data_sha256": left.get("data_sha256"), "same_test_path": same_path,
              "viewport": viewport, "frames": {}}
    if "stopped_before" in right:
        result["stopped_before"] = right["stopped_before"]
    for step in steps:
        qwindows = left["observations"].get(step, [])
        rwindows = right["observations"].get(step, [])
        if not qwindows or qwindows[0].get("dpi") != 96:
            raise ValueError(f"{a}/{step}: missing reference or wrong DPI")
        row = {"same_title_size_dpi": False, "same_stack": False, "same_enabled": False, "same_rgb": False,
               "reference": [identity(w) for w in qwindows], "candidate": [identity(w) for w in rwindows]}
        result["frames"][step] = row
        if not rwindows:
            row["issue"] = "No paired candidate window after prior mismatch"
            continue
        row.update(same_title_size_dpi=row["reference"][0] == row["candidate"][0],
                   same_stack=row["reference"] == row["candidate"],
                   same_enabled=[w["enabled"] for w in qwindows] == [w["enabled"] for w in rwindows])
        names = right.get("frame_steps", {}).get(step, [])
        if step == "main":
            names = [name for name in names if name == "native-client.png"]
        elif step == "back" and row["candidate"][0][0] == "ROOT":
            names = [name for name in names if name == "native-client-main.png"]
        elif step in {"adv", "restore"} and row["candidate"][0][0] == "ROOT":
            names = [name for name in names if name == "native-client-advanced.png"]
        else:
            names = [name for name in names if name.startswith("native-client-dialog-")]
        if len(names) != 1:
            row["issue"] = f"{len(names)} new frames; not reusing an earlier image"
            continue
        marker = right["native_frames"][names[0]]
        if marker["size"] != rwindows[0]["client"]:
            row["issue"] = "Framebuffer is not the active OS client"
            continue
        first = f"{a}/{qwindows[0]['file']}"
        second = f"{b}/{names[0]}"
        comparison = pixels.compare(first, second, regions=step in ("main", "adv"))
        row.update(reference_png=comparison["reference"], candidate_png=comparison["candidate"],
                   same_rgb=comparison["identical_rgb"])
        if "full_client" in comparison:
            row["rgb"] = comparison["full_client"]
            if "regions" in comparison:
                row["regions"] = comparison["regions"]
            if row["same_title_size_dpi"] and row["reference"][0] == ["Collection", [683, 426], 96]:
                old_state = collection_state(first)
                new_state = collection_state(second)
                row["reference_marks"] = old_state
                row["candidate_marks"] = new_state
                row["matched_marks"] = sum(v is not None and v == new_state[k] for k, v in old_state.items())
        else:
            row["issue"] = comparison["difference"]
    return result


def summarize(records):
    rows = [r for result in records.values() for r in result["frames"].values()]
    return {"observations": len(rows), "candidate_observed": sum(bool(r["candidate"]) for r in rows),
            "equal_title_size_dpi": sum(r["same_title_size_dpi"] for r in rows),
            "equal_stack": sum(r["same_stack"] for r in rows),
            "equal_enabled": sum(r["same_enabled"] for r in rows),
            "comparable_rgb": sum("rgb" in r for r in rows), "identical_rgb": sum(r["same_rgb"] for r in rows)}


def main(cases=None, *, description=None, prefix="workflows"):
    cases = CASES if cases is None else cases
    if not prefix.isascii() or not prefix.isalnum():
        raise ValueError("Invalid report prefix")
    parser = argparse.ArgumentParser(description=description or __doc__)
    parser.add_argument("--group", action="append", choices=sorted({x.group for x in cases.values()}))
    parser.add_argument("--case", action="append", choices=cases)
    parser.add_argument("--label", required=True, help="Short candidate run label")
    parser.add_argument("--exe", type=Path, help="Record a fresh, trusted QA build with gui-capture")
    parser.add_argument("--qt-label", help="Use separate private reference recordings from this label")
    parser.add_argument("--record-qt", action="store_true", help="Record the verified beta; requires --qt-label")
    args = parser.parse_args()
    for label in (args.label, args.qt_label or "none"):
        if not label.isascii() or not label.isalnum() or len(label) > 24:
            parser.error("Use an ASCII alphanumeric label up to 24 characters")
    if args.record_qt and not args.qt_label:
        parser.error("--record-qt requires a separate --qt-label")
    project = PROJECT.resolve()
    chosen = {k: v for k, v in cases.items()
              if (not args.case and not args.group) or k in (args.case or []) or v.group in (args.group or [])}
    dest = pixels.BASE / f"{prefix}-{args.label}.json"
    if dest.is_symlink() or not dest.resolve().is_relative_to(project):
        parser.error("Invalid evidence destination")
    report = {"captures": {}, "completed": False, "errors": {}}
    with tempfile.TemporaryDirectory(prefix="strata-fixtures-", dir=HERE) as tmp:
        exe = None
        digest = None
        if args.exe:
            source = args.exe.resolve(strict=True)
            if source.suffix.lower() != ".exe" or not source.is_relative_to(project):
                parser.error("Use a trusted project-local capture executable")
            raw = source.read_bytes()
            digest = hashlib.sha256(raw).hexdigest()
            exe = Path(tmp) / source.name
            exe.write_bytes(raw)
            del raw
        for key, case in chosen.items():
            try:
                if args.record_qt:
                    record(args, key, case, None)
                if exe:
                    record(args, key, case, exe)
                result = evaluate(*folders(args, key, case), case.outputs)
                if digest is not None and digest != result["candidate_sha256"]:
                    raise ValueError("Candidate executable changed")
                digest = result["candidate_sha256"]
                report["captures"][key] = result
                print(key, summarize({key: result}), flush=True)
            except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
                report["errors"][key] = str(err)
                print(key, "INVALID", str(err), flush=True)
            report["summary"] = summarize(report["captures"])
            pixels.BASE.mkdir(parents=True, exist_ok=True)
            dest.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report["completed"] = True
    dest.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("Summary", report["summary"])
    if report["errors"]:
        return 2
    return int(any(not item[k] for capture in report["captures"].values() for item in capture["frames"].values()
                   for k in ("same_stack", "same_enabled", "same_rgb")))


if __name__ == "__main__":
    sys.exit(main())
