#!/usr/bin/env python3
"""Compare PE directory and Import dialogs on private desktops using inert bytes."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui_compare import BASE, compare  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
PE = "PE:1348x485"
HEADER = "Import Header:888x609"
DEMANGLE = "Demangle:362x275"


def run(profile, label, exe, route, production=False, fixture="imp32"):
    cmd = [sys.executable, "-I", "-B", str(ROOT / "tools/gui_capture.py"),
           profile, fixture, "--same-path", "--run-label", label,
           "--ready-timeout", "90", "--wait", "4.0" if production else "1.1"]
    if profile == "rust" and not production:
        cmd += ["--require-native", "--child-timeout", "25", "--await-child", "open"]
    if exe:
        cmd += ["--exe", str(exe)]
    def step(tag, guard, x, y, wait="1.0"):
        cmd.extend(["--guard", f"{tag}:{guard}", "--step", f"{tag}:0:{x}:{y}:{wait}"])

    step("advanced", "ROOT:942x500", 837, 78)
    rust = profile == "rust"
    if route == "directories":
        # The main tree uses the pinned icons (18px pitch); DiE's Windows
        # resource-lookup fallback has iconless tree items at 15px pitch.
        step("open", "ROOT:942x500", 163, 252, "2.0")
        step("dir", PE, 157, 427 if rust else 362)
        step("debugentry", PE, 451, 210)
        step("regionstrings", PE, 337, 252, "1.5")
        step("regionhex", PE, 284, 251)
        step("menu", PE, "right", "480,211")
        if rust:
            step("child", PE, 508, 226, "1.4")
        else:
            step("focus", "die:120x92", "key", "down")
            step("child", "die:120x92", "key", "enter")
        # DiE 4.1.0 calls the two-field directory descriptor "Unknown".
        step("closed", "Unknown:888x609", "key", "esc", "1.6")
    else:
        step("open", "ROOT:942x500", 484 if rust else 572, 201, "2.0")
        if route == "header":
            # Stay off the filter row (y115..138) and open the descriptor,
            # not the DLL payload. One path works for both PE widths.
            step("menu", PE, "right", "480,150")
            if rust:
                step("child", PE, 508, 165, "1.4")
            else:
                step("focus", "die:120x46", "key", "down")
                step("child", "die:120x46", "key", "enter")
            step("selectrow", HEADER, 67, 125)
            step("strings", HEADER, 79, 412, "1.5")
            step("hex", HEADER, 29, 410)
            step("descriptorhex", HEADER, 507, 68)
            step("hexpick", HEADER, 148, 454)
            step("wide", HEADER, "resize", "1068x720")
            step("narrow", "Import Header:1068x720", "resize", "730x462")
            step("closed", "Import Header:888x462", "key", "esc", "1.6")
        else:
            step("menu", PE, "right", "785,356")
            if rust:
                step("child", PE, 820, 367)
            else:
                step("focus", "die:120x46", "key", "down")
                step("child", "die:120x46", "key", "enter")
            step("closed", DEMANGLE, 310, 252, "2.5")
    subprocess.run(cmd, check=True, cwd=ROOT, timeout=160)


def read_capture(profile, label, fixture="imp32"):
    folder = BASE / f"{profile}-{fixture}-{label}"
    return folder.name, json.loads((folder / "capture.json").read_text(encoding="utf-8"))


def evidence(ref, candidate, route):
    left, a = ref
    right, b = candidate
    if a["exe_sha256"] != "dfccbdce29d3af3fe73fe80ae1209f96b433926d1eee77eb6387c3bf2966dcef":
        raise ValueError("Reference executable is not the pinned DiE release")
    if (not a["data_sha256"] or a["data_sha256"] != b["data_sha256"]
            or a["shared_test_path"] != b["shared_test_path"] or not a["shared_test_path"]):
        raise ValueError("Snapshots use different fixtures")
    name, dims = {"header": ("Import Header", [888, 609]), "directories": ("Unknown", [888, 609]),
                  "demangle": ("Demangle", [362, 275])}[route]
    results = {}
    states = ["child", "selectrow", "strings", "hex", "descriptorhex"] if route == "header" else ["child"]
    if route == "directories":
        for tag in ("dir", "debugentry", "regionstrings", "regionhex"):
            for report in (a, b):
                stack = report["observations"].get(tag, ())
                if (len(stack) != 2 or stack[0]["title"] != "PE" or stack[0]["client"] != [1348, 485]
                        or [w["enabled"] for w in stack] != [True, False]):
                    raise ValueError(f"{tag}: wrong PE window, owner state or dimensions")
            frames = b.get("frame_steps", {}).get(tag, ())
            if frames:
                results[tag] = {"pixels": compare(f"{left}/{tag}-0.png", f"{right}/{frames[-1]}")}
    if route == "header" and "wide" in a["observations"]:
        states += ["hexpick", "wide", "narrow"]
    for stage in states:
        size = {"wide": [1068, 720], "narrow": [888, 462]}.get(stage, dims)
        ref_stack = a["observations"].get(stage, ())
        rust_stack = b["observations"].get(stage, ())
        for stack in (ref_stack, rust_stack):
            if (len(stack) != 3 or stack[0]["title"] != name or stack[0]["client"] != size
                    or stack[0]["dpi"] != 96 or stack[1]["title"] != "PE"
                    or [w["enabled"] for w in stack] != [True, False, False]):
                raise ValueError(f"{stage} has unexpected child/owner state: {[(w['title'],w['client'],w['enabled']) for w in stack]}")
        def parent_delta(stack):
            return [stack[0]["frame"][i] - stack[1]["frame"][i] for i in range(4)]
        if parent_delta(ref_stack) != parent_delta(rust_stack):
            raise ValueError(f"{stage} is not positioned like the reference relative to PE")
        rendered = [n for n in b.get("frame_steps", {}).get(stage, ()) if "-dialog-" in n]
        result = {"frame": rust_stack[0]["frame"], "reference_frame": ref_stack[0]["frame"]}
        if rendered:
            result["pixels"] = compare(f"{left}/{ref_stack[0]['file']}", f"{right}/{rendered[-1]}")
        results[stage] = result
    for capture in (a, b):
        stack = capture["observations"].get("closed", ())
        if len(stack) != 2 or stack[0]["title"] != "PE" or [w["enabled"] for w in stack] != [True, False]:
            raise ValueError("Closing the child did not restore just the PE inspector")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("route", choices=("header", "demangle", "directories"))
    parser.add_argument("--fixture", choices=("imp32", "imp64", "imp32nooft", "imp64nooft", "pedbg32", "pedbg64"))
    parser.add_argument("label")
    parser.add_argument("--exe", type=Path)
    parser.add_argument("--compare-only", action="store_true")
    parser.add_argument("--production", action="store_true", help="Assert real window state without capture instrumentation")
    args = parser.parse_args()
    if not args.label.isascii() or not args.label.isalnum():
        parser.error("Use a new label with letters and digits")
    fixture = args.fixture or ("pedbg32" if args.route == "directories" else "imp32")
    if (args.route == "directories") != fixture.startswith("pedbg"):
        parser.error("Use a pedbg fixture for directories and an imp fixture for Import tools")
    if not args.compare_only:
        for profile in ("reference", "rust"):
            run(profile, args.label, args.exe if profile == "rust" else None, args.route, args.production, fixture)
    data = evidence(read_capture("reference", args.label, fixture), read_capture("rust", args.label, fixture), args.route)
    print(json.dumps(data, indent=2, default=str))


if __name__ == "__main__":
    main()

