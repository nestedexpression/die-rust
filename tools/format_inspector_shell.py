#!/usr/bin/env python3
"""Compare the Binary inspector shell on real, hash-verified GPU/Qt captures.

Does not resize or modify images, or read outside tools/results/gui. Reports
shell-only metrics. Use gui_compare.py separately for the complete client.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from gui_compare import BASE, confirmed  # noqa: E402


def manifest(name):
    folder = (BASE / name).resolve(strict=True)
    file = (folder / "capture.json").resolve(strict=True)
    if folder.parent != BASE.resolve() or file.parent != folder:
        raise ValueError("Expected a direct capture subdirectory.")
    return json.loads(file.read_text(encoding="utf-8"))


def metric(first, second, width, x0, y0, x1, y1):
    changed = total = 0
    count = (x1 - x0) * (y1 - y0)
    for row in range(y0, y1):
        start, end = (width * row + x0) * 3, (width * row + x1) * 3
        a, b = first[start:end], second[start:end]
        if a != b:
            changed += sum(a[i:i+3] != b[i:i+3] for i in range(0, len(a), 3))
            total += sum(abs(u - v) for u, v in zip(a, b))
    return {"pixels": count, "changed": changed, "rgb_mae": round(total / (3 * count), 5)}


def state(rgb, width, height):
    def pixel(x, y):
        point = (width * y + x) * 3
        return rgb[point:point+3]

    # Sample beyond the longest fixed English label, not inside a glyph.
    marked = []
    for row, y in enumerate(range(47, min(260, height - 11), 15)):
        r, g, b = pixel(211, y)
        if r == g == b == 240:
            marked.append((row, "inactive"))
        elif r < 50 and 85 < g < 190 and b > 175:
            marked.append((row, "focused"))
    arrows = [min(pixel(x, y)[0] for x in range(i, i + 12)
                  for y in range(14, 29)) < 100 for i in (72, 99)]
    return {"selection": marked, "history": arrows}


def check(reference, candidate, steps):
    ref, rust = manifest(reference), manifest(candidate)
    if ref["profile"] not in ("reference", "supplied") or rust["profile"] != "rust":
        raise ValueError("Requires a reference capture followed by a rust capture.")
    if not ref["data_sha256"] or ref["data_sha256"] != rust["data_sha256"]:
        raise ValueError("The observations are not from the same fixture.")
    differences = 0
    for step in steps:
        if not step.isalnum():
            raise ValueError("Invalid step name.")
        frames = [n for n in rust["frame_steps"].get(step, []) if "-dialog-" in n]
        left = ref["observations"].get(step, [None])[0]
        right = rust["observations"].get(step, [None])[0]
        if not left or not right or not frames:
            print(f"{step}: no fresh paired observation")
            differences += 1
            continue
        if not all(w["title"] == "Binary" and w["dpi"] == 96 for w in (left, right)):
            raise ValueError(f"{step}: expected two Binary clients at 96 DPI")
        a, rgb = confirmed(f"{reference}/{left['file']}")
        b, alt = confirmed(f"{candidate}/{frames[-1]}")
        if (a["size"] != left["client"] or b["size"] != right["client"]
                or a["size"] != b["size"] or left["enabled"] != right["enabled"]):
            print(f"{step}: mismatched window geometry or enabled state")
            differences += 1
            continue
        width, height = a["size"]
        if width < 450 or height < 270:
            raise ValueError("Window too small to compare.")
        x = state(rgb, width, height)
        y = state(alt, width, height)
        if x != y or not x["selection"]:
            differences += 1
        print(json.dumps({"step": step, "frame": frames[-1], "size": a["size"],
                          "qt": x, "rust": y,
                          "toolbar": metric(rgb, alt, width, 0, 0, width, 39),
                          "tree": metric(rgb, alt, width, 11, 39, 235, height - 11),
                          "splitter": metric(rgb, alt, width, 235, 39, 239, height - 11)}))
    return int(differences != 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference")
    parser.add_argument("candidate")
    parser.add_argument("steps", nargs="+")
    args = parser.parse_args()
    raise SystemExit(check(args.reference, args.candidate, args.steps))
