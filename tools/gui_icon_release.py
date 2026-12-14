#!/usr/bin/env python3
"""Exercise the icon-bearing desktop release on private Windows desktops."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
sys.path.insert(0, str(HERE))
from gui_compare import BASE, confirmed  # noqa: E402

ROOT = "ROOT:942x500"
COMPACT = "ROOT:804x500"
BINARY = "Binary:815x486"
PE = "PE:1348x485"

# Expected state is after each click, while the before-guard ensures a
# coordinate is delivered only to the intended client in the test desktop.
CASES = {
    "pe": ("imp32", [
        ("advanced", ROOT, "837:78", ROOT),
        ("open", ROOT, "484:201", PE),
        ("closed", PE, "key:esc", ROOT),
    ]),
    "section": ("imp32", [
        ("advanced", ROOT, "837:78", ROOT),
        ("open", ROOT, "163:252", PE),
        ("menu", PE, "right:480,128", PE),
        ("header", PE, "508:143", "Section Header:888x609"),
        ("return", "Section Header:888x609", "key:esc", PE),
        ("closed", PE, "key:esc", ROOT),
    ]),
    "binary": ("mixedbinary", [
        ("advanced", COMPACT, "699:78", COMPACT),
        ("open", COMPACT, "380:136", BINARY),
        ("hexmenu", BINARY, "right:488,241", BINARY),
        ("dismissmenu", BINARY, "key:esc", BINARY),
        ("strings", BINARY, "80:211", BINARY),
        ("map", BINARY, "80:247", BINARY),
        ("extractor", BINARY, "80:283", BINARY),
        ("back", BINARY, "99:21", BINARY),
        ("closed", BINARY, "key:esc", COMPACT),
    ]),
    "jar": ("jar", [
        ("advanced", ROOT, "837:78", ROOT),
        ("manifest", ROOT, "160:201", "Manifest:690x400"),
        ("return", "Manifest:690x400", "key:esc", ROOT),
        ("unpack", ROOT, "779:201", "Unpack:492x227"),
        ("closed", "Unpack:492x227", "key:esc", ROOT),
    ]),
    "apk": ("apk", [
        ("advanced", ROOT, "837:78", ROOT),
        ("manifest", ROOT, "160:201", "Android manifest:690x400"),
        ("closed", "Android manifest:690x400", "key:esc", ROOT),
    ]),
}


def test(exe, label, name, production, compare_only):
    fixture, plan = CASES[name]
    suffix = label + name
    output = BASE / f"rust-{fixture}-{suffix}"
    cmd = [sys.executable, "-I", "-B", str(HERE / "gui_capture.py"), "rust", fixture,
           "--same-path", "--run-label", suffix, "--exe", str(exe), "--ready-timeout", "90",
           "--wait", "4" if production else "1.5"]
    if name == "binary":
        cmd += ["--client", "804x500"]
    if not production:
        cmd += ["--require-native", "--child-timeout", "30"]
    for stage, before, action, after in plan:
        cmd += ["--guard", f"{stage}:{before}", "--step", f"{stage}:0:{action}:2.1"]
        if not production and stage in ("open", "manifest", "unpack"):
            cmd += ["--await-child", stage]
    if not compare_only:
        subprocess.run(cmd, check=True, cwd=PROJECT, timeout=160)
    m = json.loads((output / "capture.json").read_text(encoding="utf-8"))
    if m.get("stopped_before"):
        raise ValueError(f"{name}: stopped at {m['stopped_before']}")
    for stage, _, _, expect in plan:
        title, dim = expect.split(":")
        size = list(map(int, dim.split("x")))
        stack = m["observations"][stage]
        if title == "Section Header":
            if (len(stack) != 3 or stack[0]["title"] != title or stack[0]["client"] != size
                    or stack[1]["title"] != "PE" or [w["enabled"] for w in stack] != [True, False, False]):
                raise ValueError(f"{name}/{stage}: unexpected Section Header owner stack")
            continue
        if (not stack or stack[0]["client"] != size or not stack[0]["enabled"]
                or (title == "ROOT" and (len(stack) != 1 or not stack[0]["title"].startswith("BinaryFacet v")))
                or (title != "ROOT" and (len(stack) != 2 or stack[0]["title"] != title or stack[1]["enabled"]))):
            raise ValueError(f"{name}/{stage}: unexpected window stack")
    measured = []
    if not production:
        for stage, _, _, expect in plan:
            if stage in ("advanced", "open", "manifest", "unpack", "strings", "map", "extractor", "back"):
                frames = m["frame_steps"].get(stage, ())
                valid = [f for f in frames if f.endswith(".png")]
                if not valid:
                    raise ValueError(f"{name}/{stage}: absent GPU frame")
                image, _ = confirmed(f"{output.name}/{valid[-1]}")
                if image["size"] != list(map(int, expect.split(":")[1].split("x"))):
                    raise ValueError(f"{name}/{stage}: framebuffer from wrong window")
                measured.append({"stage": stage, "file": valid[-1], "pixels": image["size"]})
    print(json.dumps({"case": name, "manifest": str(output), "exe_sha256": m["exe_sha256"],
                      "verified_stacks": len(plan), "verified_frames": measured}, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=CASES, action="append", required=True)
    parser.add_argument("--label", required=True)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--production", action="store_true")
    parser.add_argument("--compare-only", action="store_true")
    args = parser.parse_args()
    if not args.label.isascii() or not args.label.isalnum() or len(args.label) > 24:
        parser.error("Use an alphanumeric label up to 24 characters")
    for case in args.case:
        test(args.exe.resolve(), args.label, case, args.production, args.compare_only)


if __name__ == "__main__":
    main()
