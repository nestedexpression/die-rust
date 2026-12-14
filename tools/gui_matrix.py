#!/usr/bin/env python3
"""Replay and independently compare real Qt and Rust clients on a private desktop.

Default checks include every RGB pixel, controls and IsWindowEnabled on each
observed window. Paths, timers, antialiasing and focus are *not* masked. A
nonzero result is expected until the clients match exactly. --layout-only
excludes RGB equality but never silently ignores DPI, controls or modality.
No test clicks a live service, updates data, applies settings or reads a desktop.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import gui_compare as pixels  # noqa: E402

QT = "dfccbdce29d3af3fe73fe80ae1209f96b433926d1eee77eb6387c3bf2966dcef"
PAGES = ("appearance", "file", "fonts", "features", "scan", "signatures",
         "hex", "disasm", "online", "info")
CLICK_PAGES = [f"{name}:0:40:{20+index*15}:0.9" for index, name in enumerate(PAGES)]
ANALYSIS = ["info:0:46:47:1.2", "back:0:113:94:1.4", "hash:0:48:168:1",
            "strings:0:49:184:1", "entropy:0:48:230:1", "hex:0:46:138:1"]
STOCK_QT = ["advance:0:837:78:0.6", "yara:0:785:165:2.0", "error2:0:442:77:0.6",
            "error1:0:442:77:0.6", "yaraview:0:442:77:2.5"] + ANALYSIS
STOCK_RUST = [f"ok{i}:0:enter:0:1.3" for i in range(1, 4)] + ANALYSIS
SUPPLIED = ["rule:0:333:91:1.2", "info:0:46:47:1.1", "revisit:0:113:94:1.4"]

# Name, horizontal centre, vertical centre. Dark inner check-mark counts
# inside the same 10x10 sample, not the box outline, label or surrounding text.
# These anchors apply only at the reference's 96 DPI, 509x722 Options client.
BOXES = {
    "appearance": [("stay_on_top", 192, 21), ("single_application", 192, 48)],
    "file": [(name, 192, 30 + idx*27) for idx, name in enumerate(
        ("last_directory", "backup", "history", "context_menu", "system_variable"))],
    "features": [("sse2", 201, 144), ("avx2", 201, 171)],
    "scan": [
        ("scan_after_open", 192, 21), ("recursive", 196, 70), ("deep", 196, 97),
        ("heuristic", 196, 124), ("resources", 196, 151), ("overlay", 196, 178),
        ("aggressive", 303, 70), ("verbose", 303, 97), ("all_types", 303, 124),
        ("archives", 303, 151), ("format", 192, 209), ("profiling", 192, 236),
        ("hide_unknown", 192, 263), ("sort", 192, 290), ("cache", 192, 317),
        ("highlight", 192, 342), ("custom", 193, 540),
    ],
    "hex": [("colons", 192, 21)],
    "disasm": [("uppercase", 192, 87), ("colons", 192, 114), ("highlight", 193, 139)],
}


def options_state(rgb):
    def samples(x, y):
        for yy in range(y-5, y+5):
            for xx in range(x-5, x+5):
                i = 3 * (yy*509 + xx)
                yield rgb[i:i+3]

    # The right part of the selected navigation row has a blue highlight;
    # every unselected row is white there. An ambiguous image is an error.
    active = [label for i, label in enumerate(PAGES)
              if sum(1 for r, g, b in samples(150, 19 + 15*i)
                     if b > 140 and b-r > 100 and b > g) >= 90]
    if len(active) != 1:
        raise ValueError(f"Indeterminate Options selection: {active}")
    page = active[0]
    state = {}
    for key, x, y in BOXES.get(page, ()):
        dark = sum(1 for px in samples(x, y) if max(px) < 120)
        if 1 <= dark < 5:
            raise ValueError(f"Indeterminate check mark {page}.{key}: {dark} pixels")
        state[key] = dark >= 5
    return {"selected": page, "checked": state}


def capture(args, suite, reference):
    cmd = [sys.executable, "-I", "-B", str(HERE / "gui_capture.py")]
    fixture = "empty" if suite == "options" else "pe32"
    profile = ("supplied" if suite == "supplied" else "reference") if reference else "rust"
    cmd += [profile, fixture, "--ready-timeout", "90", "--wait", "2" if reference else "0.3",
            "--run-label", "complete" if reference else args.label]
    if reference:
        if suite == "options":
            steps = ["options:0:888:420:0.8"] + CLICK_PAGES
        elif suite == "stock":
            steps = STOCK_QT
        else:
            steps = ["advance:0:837:78:0.6", "yara:0:785:165:4"] + SUPPLIED
    else:
        cmd += ["--require-native", "--exe", str(args.exe.resolve(strict=True)),
                "--wait-dialog", "170", "--dialog", "options" if suite == "options" else "yara"]
        if suite == "supplied":
            cmd += ["--supplied-yara"]
        if suite == "stock":
            cmd += ["--legacy-yara"]
        steps = {"options": CLICK_PAGES, "stock": STOCK_RUST, "supplied": SUPPLIED}[suite]
        # The stock Qt captures use a 15px tree without visible icons.
        # The Rust build includes the 16px resources at 18px row spacing.
        tree_y = {"info": 49, "back": 103, "revisit": 103, "hash": 193,
                  "strings": 211, "entropy": 265, "hex": 157}
        steps = list(steps)
        for i, step in enumerate(steps):
            action = step.split(":")
            if action[0] in tree_y:
                action[2:4] = ["92", str(tree_y[action[0]])]
                steps[i] = ":".join(action)
    for step in steps:
        cmd += ["--step", step]
    subprocess.run(cmd, check=True, cwd=HERE.parent, timeout=360)


def read(folder):
    root = pixels.BASE.resolve(strict=True)
    file = (root / folder / "capture.json").resolve(strict=True)
    if not file.is_relative_to(root) or file.stat().st_size > 4_000_000:
        raise ValueError("Invalid GUI evidence")
    return json.loads(file.read_text(encoding="utf-8"))


def windows(observations):
    # Ignore the chosen product name of the root only. No handle or position
    # comparison across launches. Compare the whole modal stack, not only top.
    return [{"window": "root" if w["client"] == [942, 500] else w["title"],
             "size": w["client"], "dpi": w.get("dpi"), "enabled": w["enabled"]}
            for w in observations]


def compare_frame(folder_a, folder_b, a, b, step_a, step_b, page=None, root=False):
    obs_a, obs_b = a["observations"][step_a], b["observations"][step_b]
    frame_a = obs_a[0]["file"]
    if root:
        frame_b = "native-client.png"
        obs_b = [w for w in obs_b if w["client"] == [942, 500]]
    else:
        frames = [n for n in b["frame_steps"][step_b] if n.startswith("native-client-dialog-")]
        if not frames and step_a == step_b == "rule":
            # The QA build emits one frame per tab/diagnostic change; an
            # in-place selection need not trigger its own frame. Keep the
            # missing raw comparison explicit. Never re-use a later frame.
            left, _ = pixels.confirmed(folder_a + "/" + frame_a)
            wa, wb = windows(obs_a), windows(obs_b)
            return {"reference": left, "candidate": None, "reference_windows": wa, "candidate_windows": wb,
                    "same_windows": wa == wb, "same_rgb": None, "same_controls": None,
                    "unobserved": "No child capture on in-place selection. Revisit is a separate comparison."}
        if len(frames) != 1:
            raise ValueError(f"{folder_b}/{step_b}: expected one child frame; got {frames}")
        frame_b = frames[0]
    left, first = pixels.confirmed(folder_a + "/" + frame_a)
    right, second = pixels.confirmed(folder_b + "/" + frame_b)
    if (left["data_sha256"] != right["data_sha256"] or left["exe_sha256"] != QT
            or left["size"] != obs_a[0]["client"] or right["size"] != obs_b[0]["client"]):
        raise ValueError("Capture/fixture identity or OS geometry mismatch")
    wa, wb = windows(obs_a), windows(obs_b)
    if root:
        # The candidate's root screenshot is emitted *before* opening its
        # first child, while the subsequent OS snapshot may have a modal.
        wa[0].pop("enabled")
        wb[0].pop("enabled")
    record = {"reference": left, "candidate": right, "reference_windows": wa, "candidate_windows": wb,
              "same_windows": wa == wb, "same_rgb": False, "same_controls": None}
    if left["size"] == right["size"]:
        w, h = left["size"]
        record["pixels"] = pixels.count(first, second, w, (0, 0, w, h))
        record["same_rgb"] = not record["pixels"]["different_rgb"]
        if page:
            if [w, h] != [509, 722]:
                raise ValueError("Not a 96 DPI Options frame")
            state_a, state_b = options_state(first), options_state(second)
            record.update(reference_controls=state_a, candidate_controls=state_b,
                          same_controls=state_a == state_b and state_a["selected"] == page)
    return record


def compare(suite, label):
    folder_a, folder_b, steps = {
        "options": ("reference-empty-complete", f"rust-empty-{label}-options",
                    [("options", "main", "file")] + [(k, k, k) for k in PAGES]),
        "stock": ("reference-pe32-complete", f"rust-pe32-{label}-yara",
                  [("yara", "main", None), ("error2", "ok1", None), ("error1", "ok2", None),
                   ("yaraview", "ok3", None)] + [(s.split(":")[0], s.split(":")[0], None) for s in ANALYSIS]),
        "supplied": ("supplied-pe32-complete", f"rust-pe32-{label}-supplied-yara",
                     [("yara", "main", None)] + [(s.split(":")[0], s.split(":")[0], None) for s in SUPPLIED]),
    }[suite]
    a, b = read(folder_a), read(folder_b)
    if (a["exe_sha256"] != QT or b["profile"] != "rust" or a["fixture"] != b["fixture"]
            or (a["profile"] == "supplied") != (suite == "supplied")
            or bool(b.get("supplied_yara")) != (suite == "supplied")):
        raise ValueError("Wrong executable, profile or fixture")
    v = b["viewport"]
    if (v["inner_size"] != [942, 500] or
            any(v[n] != 1 for n in ("pixels_per_point", "native_pixels_per_point", "zoom_factor"))):
        raise ValueError(f"Unsupported scale/zoom/geometry: {v}")
    if any(w.get("dpi") != 96 for r in (a, b) for ws in r["observations"].values() for w in ws):
        raise ValueError("Re-record both suites at measured 96 DPI")
    result = {"reference_exe": a["exe_sha256"], "candidate_exe": b["exe_sha256"], "viewport": v, "frames": {}}
    frames = result["frames"]
    frames["main"] = compare_frame(folder_a, folder_b, a, b, "main", "main", root=True)
    for step_a, step_b, page in steps:
        frames[step_a] = compare_frame(folder_a, folder_b, a, b, step_a, step_b, page)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=["options", "stock", "supplied", "all"])
    parser.add_argument("--label", required=True, help="Local candidate capture label")
    parser.add_argument("--exe", type=Path, help="Trusted Rust QA executable built with gui-capture")
    parser.add_argument("--capture", action="store_true", help="Refresh Rust captures before comparison")
    parser.add_argument("--reference", action="store_true", help="Refresh pinned reference before comparison")
    parser.add_argument("--layout-only", action="store_true", help="Do not require exact RGB pixels for the exit status")
    args = parser.parse_args()
    if not args.label.isascii() or not args.label.isalnum() or len(args.label) > 40:
        parser.error("Use a short alphanumeric label")
    if args.capture and not args.exe:
        parser.error("--capture requires --exe")
    suites = ["options", "stock", "supplied"] if args.suite == "all" else [args.suite]
    results = {}
    hashes = set()
    for suite in suites:
        if args.reference:
            capture(args, suite, True)
        if args.capture:
            capture(args, suite, False)
        result = compare(suite, args.label)
        hashes.add(result["candidate_exe"])
        if len(hashes) != 1:
            raise ValueError("Candidate executable changed between runs; compare separate suites instead")
        results[suite] = result
        print(f"{suite} {result['candidate_exe']}")
        for key, r in result["frames"].items():
            print(f"  {key:12s} windows={r['same_windows']!s:5s} controls={r['same_controls']!s:5s}"
                  f" RGB_diff={r.get('pixels', {}).get('different_rgb', r.get('unobserved', 'size mismatch'))}", flush=True)
    out = pixels.BASE / f"matrix-{args.label}-{args.suite}.json"
    if out.is_symlink():
        raise ValueError("Refusing to overwrite a link")
    out.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    good = all(not r.get("unobserved") and r["same_windows"] and r["same_controls"] is not False and (args.layout_only or r["same_rgb"])
               for s in results.values() for r in s["frames"].values())
    return int(not good)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, KeyError, ValueError, IndexError, struct.error, zlib.error, subprocess.SubprocessError) as exc:
        print(f"gui_matrix: {exc}", file=sys.stderr)
        sys.exit(2)
