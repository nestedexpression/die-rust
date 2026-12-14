#!/usr/bin/env python3
"""Check each safe Binary inspector page with its actual navigation control."""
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
BINARY = "Binary:815x486"
# VirusTotal is intentionally not invoked: this matrix must stay local.
INDEX = {"info": 0, "nfd": 1, "die": 2, "yara": 3, "visualization": 5,
         "hex": 6, "disasm": 7, "hash": 8, "strings": 9, "signatures": 10,
         "map": 11, "entropy": 12, "extractor": 13, "search": 14}
CASES = {
    "results": ("nfd","die","yara","info"),
    "static": ("hex","disasm","strings","signatures"),
    "metrics": ("hash","map","entropy","visualization"),
    "tools": ("extractor","search"),
}

def run(args, group):
    series = args.label + group
    path = BASE / f"rust-mixedbinary-{series}-supplied"
    targets = CASES[group]
    # The Binary button opens Hex already. Do not demand a second fresh
    # framebuffer from selecting the current page again.
    checked = tuple(page for page in targets if page != "hex")
    cmd = [sys.executable, "-I", "-B", str(HERE / "gui_capture.py"), "rust", "mixedbinary",
           "--same-path", "--supplied-yara", "--run-label", series, "--exe", str(args.exe.resolve()),
           "--ready-timeout", "90", "--wait", "4" if args.production else "1.5"]
    if not args.production:
        cmd += ["--require-native", "--child-timeout", "25", "--await-child", "open"]
    def step(tag, guard, action, delay):
        cmd.extend(["--guard", f"{tag}:{guard}", "--step", f"{tag}:0:{action}:{delay}"])
    step("advanced", ROOT, "837:78", 1.4)
    step("open", ROOT, "518:136", 2.4)
    for name in checked:
        step(name, BINARY, f"90:{49 + 18*INDEX[name]}", 2.3 if name != "yara" else 3.8)
    step("closed", BINARY, "key:esc", 2.0)
    if not args.compare_only:
        subprocess.run(cmd, check=True, cwd=PROJECT, timeout=160)
    m = json.loads((path / "capture.json").read_text(encoding="utf-8"))
    if m.get("stopped_before"):
        raise ValueError(f"{group} blocked before completed navigation: {m['stopped_before']}")
    active = m["observations"]["open"][0]["hwnd"]
    observed = {}
    for name in ("open", *checked):
        stack = m["observations"].get(name, [])
        if (len(stack) != 2 or stack[0]["title"] != "Binary" or stack[0]["hwnd"] != active
                or stack[0]["client"] != [815,486] or not stack[0]["enabled"] or stack[1]["enabled"]):
            raise ValueError(f"{name}: did not retain the same enabled Binary inspector")
        if not args.production:
            frames = m["frame_steps"].get(name, ())
            if not frames:
                raise ValueError(f"{name}: no fresh application framebuffer")
            image, _ = confirmed(f"{path.name}/{frames[-1]}")
            if image["size"] != [815,486]:
                raise ValueError(f"{name}: frame from a different window")
            observed["hex" if name == "open" and "hex" in targets else name] = image["path"]
    closed = m["observations"].get("closed", ())
    if len(closed) != 1 or not closed[0]["enabled"]:
        raise ValueError("Closing the inspector did not reenable the main app")
    print(json.dumps({"group": group, "exe": m["exe_sha256"], "pages": targets,
                      "manifest": path.name, "gpu_frames": observed}, indent=2))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--group", action="append", choices=CASES, required=True)
    parser.add_argument("--label", required=True)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--production", action="store_true")
    parser.add_argument("--compare-only", action="store_true")
    args = parser.parse_args()
    if not args.label.isascii() or not args.label.isalnum() or len(args.label) > 24:
        parser.error("Use a fresh short alphanumeric label")
    for group in args.group:
        run(args,group)

if __name__ == "__main__":
    main()
