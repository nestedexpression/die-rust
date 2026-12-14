#!/usr/bin/env python3
"""Exercise Advanced -> Import using GUI clients on the private test desktop.

From rust/, for example:
 python -I -B tools/format_inspector_import.py --label impbefore
 python -I -B tools/format_inspector_import.py --label trial01 --exe target/debug/binaryfacet-gui.exe
 python -I -B tools/format_inspector_import.py --label trial01 --group workflow --group stress --exe target/debug/binaryfacet-gui.exe
 python -I -B tools/format_inspector_import.py --label installed01 --production --exe BinaryFacet.exe

Use --record-qt LABEL to produce another reference set; --qt-label LABEL
selects a previously recorded one. Without --exe, compare existing evidence.
0 = equal on the measured dimensions, 1 = observed mismatch, 2 = incomplete.
--production measures only native window state, NOT RGB or visible contents.
"""
from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
sys.path.insert(0, str(HERE))

import gui_compare as pixels
from pe_import_fixture import PRIMARY_CASES, fixture

PIN = "dfccbdce29d3af3fe73fe80ae1209f96b433926d1eee77eb6387c3bf2966dcef"
ROOT = "ROOT:942x500"
PE = "PE:1348x485"
HEADER = "Import Header:888x609"
POPUP = "die:120x46"
OPEN = (("advanced", "837:78", ROOT), ("open", "573:200", ROOT))
SECOND = (("second", "1198:168", PE), ("info", "64:422", PE))
REGIONS = {
    "toolbar": (0, 0, 1348, 39),
    "navigation": (11, 39, 259, 474),
    "hash_area": (263, 39, 1337, 92),
    "hash64": (266, 60, 408, 82),
    "hash32": (422, 60, 535, 82),
    "hash64_text": (277, 64, 395, 79),
    "hash32_text": (444, 64, 512, 79),
    "library_rows": (263, 139, 1337, 264),
    "function_rows": (263, 345, 1337, 473),
    "libraries": (263, 92, 1337, 265),
    "controls": (263, 265, 1337, 298),
    "functions": (263, 298, 1337, 474),
}


@dataclass(frozen=True)
class Case:
    document: str
    reference: str
    tail: tuple = ()
    group: str = "primary"
    suffix: str = ""

    @property
    def steps(self):
        if self.group in ("stress", "extra"):
            return (OPEN[0], ("open", "574:201", ROOT)) + self.tail
        return OPEN + self.tail

    @property
    def absent(self):
        return self.document.endswith("none")


def primary(name):
    if name in ("imp32", "imp64"):
        return Case(name, "impbase")
    if name in ("imp32nooft", "imp64nooft", "imp32truncated"):
        return Case(name, "impedge2", SECOND)
    return Case(name, "impedge1")


CASES = {name: primary(name) for name in PRIMARY_CASES}
for variant, actions in {
    "keys": (("first", "1186:149", PE),
               ("next", "key:down", PE),
               ("prev", "key:up", PE),
               ("symbol", "789:356", PE),
               ("bottom", "key:end", PE),
               ("home", "key:home", PE)),
    "filter": (("libfield", "1180:126", PE),
               ("libinput", "importfilter:beta", PE),
               ("beta", "1188:149", PE),
               ("symfield", "800:333", PE),
               ("syminput", "importfilter:size", PE)),
    "view": (("second", "1185:168", PE), ("info", "63:422", PE), ("back", "76:22", PE),
             ("large", "resize:1363x653", PE), ("small", "resize:815x486", "PE:1363x653")),
    # Move two pixels along the SAME header for the second click: an inactive
    # Win32 client may coalesce exact repeated WM_MOUSEMOVE coordinates.
    "sort": (("sort1", "1170:102", PE), ("sort2", "1172:102", PE),
             ("lower", "866:308", PE), ("lower2", "868:308", PE),
             ("wide", "resize:1548x700", PE), ("tall", "resize:1348x920", "PE:1548x700"),
             ("narrow", "resize:940x450", "PE:1348x920")),
    "header": (("header", "double:1185,150", PE),),
    "secondhdr": (("second", "1172:168", PE), ("header", "double:1185,168", PE),
                  ("pick", "70:124", HEADER), ("text", "75:412", HEADER),
                  ("hex", "506:125", HEADER)),
    "keydem": (("fun", "right:785,356", PE), ("focus", "key:down", POPUP),
               ("child", "key:enter", POPUP)),
    # Open a copy submenu with Right only. No clipboard command is activated.
    "keycopy": (("box", "right:1185,150", PE), ("top", "key:down", POPUP),
                ("sub", "key:down", POPUP), ("copy", "key:right", POPUP)),
}.items():
    CASES[variant] = Case("imp32", "imp" + variant, actions,
                          "menus" if variant in ("keydem", "keycopy") else
                          "input" if variant in ("keys", "filter") else "workflow", variant)
for name in ("imp32many", "imp64many"):
    CASES[name] = Case(name, "impstress",
                       (("second", "1191:169", PE), ("scroll", "wheeldown:946,370", PE),
                        ("wide", "resize:1450x700", PE)), "stress")
for name in ("imp32emptydll", "imp32meta", "imp32reversed"):
    CASES[name] = Case(name, "impstress", (("second", "1191:169", PE), ("info", "69:424", PE)), "extra")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def label(value):
    if not re.fullmatch(r"[a-zA-Z0-9]{1,28}", value):
        raise argparse.ArgumentTypeError("Use 1-28 letters or digits for a run label")
    return value


def folders(args, case):
    left = args.record_qt or args.qt_label
    return (f"reference-{case.document}-" + (left + case.suffix if left else case.reference),
            f"rust-{case.document}-{args.label}{case.suffix}")


def record(args, case, exe):
    qt = exe is None
    target = folders(args, case)[int(not qt)]
    if (pixels.BASE / target).exists():
        raise ValueError(f"{target} already exists: use a fresh label")
    cmd = [sys.executable, "-I", "-B", str(HERE / "gui_capture.py"),
           "reference" if qt else "rust", case.document,
           "--run-label", target.split("-")[-1], "--same-path", "--ready-timeout", "90",
           "--wait", "3.5" if not qt and args.production else "0.9"]
    if not qt:
        cmd += ["--exe", str(exe)]
        if not args.production:
            cmd += ["--require-native", "--child-timeout", "30"]
            if not case.absent:
                cmd += ["--await-child", "open"]
    for tag, action, guard in case.steps:
        # Qt menus have their own HWND. The egui menu is on the existing PE
        # client; measure that real stack difference, never send a global key.
        if not qt and guard == POPUP:
            guard = PE
        delay = 1.5 if not qt and args.production else 1.2 if tag == "open" else 0.9
        if not qt and tag == "advanced":
            delay = 2.2
        cmd += ["--step", f"{tag}:0:{action}:{delay}", "--guard", f"{tag}:{guard}"]
    print("Record", target, flush=True)
    job = subprocess.run(cmd, cwd=PROJECT, shell=False, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=215,
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if job.returncode:
        manifest = pixels.BASE / target / "capture.json"
        if not qt and b"Stopped before unexpected window" in job.stdout and manifest.is_file():
            return
        raise RuntimeError(f"{target} capture failed: {job.stdout[-300:]!r} {job.stderr[-350:]!r}")


def load(folder):
    path = (pixels.BASE / folder / "capture.json").resolve(strict=True)
    if path.parent.parent != pixels.BASE.resolve():
        raise ValueError("Invalid evidence directory")
    return json.loads(path.read_text(encoding="utf-8"))


def windows(entries, qt):
    result = []
    for item in entries:
        title = item["title"]
        if ((qt and title.startswith("Detect It Easy v4.1.0 [")) or
                (not qt and title == "BinaryFacet v0.1.0")):
            title = "ROOT"
        result.append([title, item["client"], item["dpi"], item["enabled"]])
    return result


def compare_image(qdir, rdir, left, right, qwindow, filename, step, size):
    a, first = pixels.confirmed(f"{qdir}/" + qwindow["file"])
    b, second = pixels.confirmed(f"{rdir}/" + filename)
    for image, record in ((a, left), (b, right)):
        if any(image[k] != record[k] for k in ("exe_sha256", "data_sha256")):
            raise ValueError("Image, executable or fixture digest changed")
        if image["size"] != size:
            raise ValueError("Image does not cover the expected client")
    w, h = size
    rects = {}
    if size == [1348, 485] and qwindow["title"] == "PE" and step != "info":
        rects = REGIONS
    if step == "advanced":
        rects = {"import_button": (529, 189, 620, 212)}
    return {"reference": a["path"], "candidate": b["path"],
            "full": pixels.count(first, second, w, (0, 0, w, h)),
            "regions": {name: pixels.count(first, second, w, r) for name, r in rects.items()}}


def evaluate(args, case, expected_exe):
    qdir, rdir = folders(args, case)
    left, right = load(qdir), load(rdir)
    data_digest = sha(fixture(case.document))
    paired = f"paired/{data_digest[:12]}/{case.document}.bin"
    if (left["profile"] != "reference" or left["exe_sha256"] != PIN
            or right["profile"] != "rust"
            or not re.fullmatch(r"[a-f0-9]{64}", right["exe_sha256"])
            or (expected_exe is not None and expected_exe != right["exe_sha256"])):
        raise ValueError("Unpinned executable or mixed candidate binaries")
    for record in (left, right):
        if (record.get("shared_test_path") != paired or record.get("fixture") != case.document
                or record["data_sha256"] != data_digest or record.get("dialog")):
            raise ValueError("Inputs, paths or real Advanced entry point disagree")
    if not args.production:
        viewport = right.get("viewport", {})
        if any(viewport.get(k) != 1 for k in ("native_pixels_per_point", "pixels_per_point", "zoom_factor")):
            raise ValueError("Comparison requires actual 1:1 GPU capture")
    report = {"reference": qdir, "candidate": rdir, "fixture": case.document,
              "candidate_sha256": right["exe_sha256"], "data_sha256": data_digest,
              "shared_test_path": paired, "steps": {}, "problems": [], "differences": []}
    if "stopped_before" in right:
        report["stopped_before"] = right["stopped_before"]
    order = ["main"] + [step[0] for step in case.steps]
    if left["step_blocks"] != order:
        raise ValueError(f"{qdir} reference has unexpected actions")
    if right["step_blocks"] != order:
        report["problems"].append("candidate action sequence incomplete or changed")
    used = set()
    for tag in order:
        lhs, rhs = left["observations"][tag], right["observations"].get(tag, [])
        q, r = windows(lhs, True), windows(rhs, False)
        item = report["steps"][tag] = {"reference": q, "candidate": r}
        if not q or any(w[2] != 96 for w in q):
            raise ValueError(f"Unverified Qt DPI or absent Qt client for {tag}")
        if tag in ("main", "advanced") or (tag == "open" and case.absent):
            if q != [["ROOT", [942, 500], 96, True]]:
                raise ValueError(f"Unexpected reference main client for {tag}")
        elif tag == "open" and q[0] != ["PE", [1348, 485], 96, True]:
            raise ValueError(f"Unexpected reference PE client for {tag}")
        if not r:
            report["problems"].append(f"{tag}: no window")
            continue
        if q != r:
            report["differences"].append(f"{tag}: window stack")
        # A PE panel change or child dialog must not replace the owning
        # application window. Compare handle continuity, never numeric HWNDs.
        for title, start in (("ROOT", "main"), ("PE", "open")):
            def stable(manifest, stack, actual, qt):
                if title not in [w[0] for w in stack]:
                    return None
                original = manifest["observations"].get(start, [])
                for now, identity in zip(actual, stack):
                    if identity[0] == title:
                        return any(w["hwnd"] == now["hwnd"] and label[0] == title
                                   for w, label in zip(original, windows(original, qt)))
                return None
            expected = stable(left, q, lhs, True)
            observed = stable(right, r, rhs, False)
            if expected != observed:
                report["differences"].append(f"{tag}: {title} handle continuity")
        if args.production or tag == "main":
            continue
        fresh = right["frame_steps"].get(tag, [])
        if len(set(fresh)) != len(fresh) or used.intersection(fresh):
            raise ValueError(f"Repeated frame name for {tag}")
        used.update(fresh)
        if tag == "open" and case.absent:
            if any(name.startswith("native-client-dialog-") for name in fresh):
                report["differences"].append("disabled Import produced a child")
            item["note"] = "Absence checked by native stack, not a second render."
            continue
        if q[0][:3] != r[0][:3]:
            item["note"] = "Different active clients: no RGB comparison."
            continue
        size = q[0][1]
        matches = [f for f in fresh if right["native_frames"][f]["size"] == size]
        if len(matches) != 1:
            report["problems"].append(f"{tag}: {len(matches)} fresh compatible GPU frames")
            item["fresh"] = fresh
            continue
        image = compare_image(qdir, rdir, left, right, lhs[0], matches[0], tag, size)
        item["rgb"] = image
        if image["full"]["different_rgb"]:
            report["differences"].append(f"{tag}: RGB")
    return report


def select(args):
    groups = args.group or ([] if args.case else ["primary"])
    return {k: v for k, v in CASES.items() if v.group in groups or k in (args.case or [])}


@contextlib.contextmanager
def snapshot(path):
    if path is None:
        yield None, None
        return
    original = path.resolve(strict=True)
    target = (PROJECT / "target").resolve(strict=True)
    if not (original == PROJECT / "BinaryFacet.exe" or
            original.is_relative_to(target) and re.fullmatch(
                r"(?:binaryfacet-gui|BinaryFacet|qa-[a-zA-Z0-9_.-]+|binaryfacet-parity-[0-9]{8}[a-z]?-qa)\.exe", original.name)):
        raise ValueError("Use a local project BinaryFacet GUI build")
    # Cargo and the other investigators can continue building while the
    # private-desktop harness gets a single fixed executable for all cases.
    with tempfile.TemporaryDirectory(prefix="qa-import-", dir=target) as temp:
        data = original.read_bytes()
        copy = Path(temp) / original.name
        copy.write_bytes(data)
        yield copy, sha(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", type=label, required=True)
    parser.add_argument("--group", action="append", choices=sorted({c.group for c in CASES.values()}))
    parser.add_argument("--case", action="append", choices=sorted(CASES))
    parser.add_argument("--exe", type=Path, help="Record a fresh local candidate before comparison")
    parser.add_argument("--production", action="store_true", help="Native stack only, no RGB matching")
    refs = parser.add_mutually_exclusive_group()
    refs.add_argument("--qt-label", type=label)
    refs.add_argument("--record-qt", type=label)
    args = parser.parse_args()
    chosen = select(args)
    overall = {"qt_sha256": PIN, "production_stack_only": args.production,
               "route": "GUI file argument / Advanced checkbox / Import button",
               "cases": {}, "errors": {}}
    status = 0
    with snapshot(args.exe) as (exe, digest):
        for name, case in chosen.items():
            try:
                if args.record_qt:
                    record(args, case, None)
                if exe:
                    record(args, case, exe)
                result = evaluate(args, case, digest)
                digest = result["candidate_sha256"]
                overall["cases"][name] = result
                status = max(status, 2 if result["problems"] else int(bool(result["differences"])))
                rgb = {step: v["rgb"]["full"]["percent_different"]
                       for step, v in result["steps"].items() if "rgb" in v}
                print(name, digest[:8], "RGB % different", rgb, "nonpixel",
                      [v for v in result["differences"] if not v.endswith(": RGB")],
                      "incomplete", result["problems"], flush=True)
            except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                status = 2
                overall["errors"][name] = str(error)
                print(name, "ERROR", error, flush=True)
    overall["candidate_sha256"] = digest
    overall["status"] = status
    selected = sorted(args.group or []) + sorted(args.case or [])
    suffix = "-" + "-".join(selected) if selected else ""
    if len(suffix) > 85:
        suffix = "-" + sha(suffix.encode())[:12]
    if args.production:
        suffix += "-stack"
    destination = pixels.BASE / ("import-" + args.label + suffix + ".json")
    if destination.is_symlink() or destination.resolve().parent != pixels.BASE.resolve():
        raise ValueError("Invalid evidence destination")
    destination.write_text(json.dumps(overall, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(destination.relative_to(PROJECT), flush=True)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
