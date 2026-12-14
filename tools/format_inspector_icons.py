#!/usr/bin/env python3
"""Check stock inspector icons in saved GPU frames, without touching an app.

From rust/: python -I -B tools/format_inspector_icons.py --label iconpanelsA
Add --exe to record a new local instrumented GUI build through the actual
Advanced checkbox and inspector navigation. No dialog shortcut, clipboard,
network action or selection of a Save button. Input is a generated binary.
"""
from __future__ import annotations

import argparse
import collections
import functools
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import zlib

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
sys.path.insert(0, str(HERE))

from gui_compare import BASE, confirmed
from format_inspector_import import label, snapshot

ASSETS = PROJECT / "src" / "gui" / "icons"
DEFAULT = "Binary:815x486"
ROOT = "ROOT:942x500"
WIDE = "Binary:1363x653"
ROUTE = (
    ("advanced", "837:78", ROOT),
    ("strings", "591:136", ROOT),
    ("info", "73:49", DEFAULT),
    ("hash", "74:193", DEFAULT),
    ("entropy", "77:265", DEFAULT),
    ("visual", "82:139", DEFAULT),
    ("search", "85:301", DEFAULT),
    ("signature", "80:229", DEFAULT),
    ("nfd", "98:67", DEFAULT),
    ("die", "103:85", DEFAULT),
    ("wide", "resize:1363x653", DEFAULT),
    ("expanded", "85:211", WIDE),
)
EXPECTED = {
    # Two independent toolbar bands in the main window.
    "advanced": [(124, ("Info", "MemoryMap", "Disasm", "Binary", "String", "Signature", "Virustotal")),
                 (152, ("Mime", "Image", "Search", "Hash", "Entropy", "Extract", "Yara"))],
    "strings": [(39, ("Save", "Search"))],
    "expanded": [(39, ("Save", "Search"))],
    "info": [(39, ("Refresh", "Save"))],
    "hash": [(39, ("Refresh", "Save"))],
    "entropy": [(39, ("Refresh",)), (69, ("Save", "Save"))],
    "visual": [(39, ("Save", "Refresh"))],
    "search": [(39, ("String", "Signature", "Value", "Save", "Search"))],
    "signature": [(39, ("Save", "Search"))],
    "nfd": [(39, ("Save", "Search"))],
    "die": [(39, ("Signature", "Save", "Search"))],
    "wide": [(39, ("Signature", "Save", "Search"))],
}


@functools.lru_cache(maxsize=32)
def template(icon):
    """Use exact opaque pixels, or high-opacity samples on translucent icons."""
    data = (ASSETS / f"{icon}.16.16.png").read_bytes()
    if not data.startswith(b"\x89PNG\r\n\x1a\n") or len(data) > 65536:
        raise ValueError(f"{icon}: expected a small original PNG")
    w, h, depth, typ, c, f, lace = struct.unpack_from(">IIBBBBB", data, 16)
    if not (w == 16 and h in (15, 16) and (depth, typ, c, f, lace) == (8, 6, 0, 0, 0)):
        raise ValueError(f"{icon}: expected non-interlaced native RGBA")
    source = bytearray()
    position = 8
    while position + 12 <= len(data):
        length, chunk = struct.unpack_from(">I4s", data, position)
        body = data[position + 8:position + 8 + length]
        if len(body) != length or zlib.crc32(chunk + body) != struct.unpack_from(">I", data, position + length + 8)[0]:
            raise ValueError(f"{icon}: invalid PNG chunk")
        position += 12 + length
        if chunk == b"IDAT":
            source.extend(body)
        if chunk == b"IEND":
            break
    d = zlib.decompressobj()
    raw = d.decompress(source, h * 65 + 1)
    if len(raw) != h * 65 or not d.eof:
        raise ValueError(f"{icon}: wrong pixel count")
    rows = []
    prior = bytes(64)
    for y in range(h):
        kind = raw[y * 65]
        row = bytearray(raw[y * 65 + 1:(y + 1) * 65])
        for i in range(len(row)):
            a = row[i-4] if i >= 4 else 0
            b = prior[i]
            p = prior[i-4] if i >= 4 else 0
            paeth = min((a, b, p), key=lambda k: abs(a + b - p - k))
            value = (0, a, b, (a + b) // 2, paeth)[kind]
            row[i] = (row[i] + value) & 255
        rows.append(row)
        prior = row

    # Virustotal is natively 16x15. For its 16x16 toolbar cell, compare
    # only opaque vertical neighbours following the renderer's bilinear scale.
    points = []
    soft = []
    for y in range(16):
        sy = min(h - 1., max(0., (y + .5) * h / 16 - .5))
        lo = int(sy)
        hi = min(h - 1, lo + 1) if sy != lo else lo
        for x in range(16):
            p = x * 4
            if rows[lo][p+3] == rows[hi][p+3] == 255:
                rgb = tuple(round(rows[lo][p+k] * (1.-sy+lo) + rows[hi][p+k] * (sy-lo)) for k in range(3))
                points.append((x, y, *rgb))
            elif min(rows[lo][p+3], rows[hi][p+3]) >= 176:
                def channel(row, k):
                    c, alpha = row[p+k], row[p+3] / 255.
                    return c * alpha + 245 * (1.-alpha)
                rgb = tuple(round(channel(rows[lo], k) * (1.-sy+lo) +
                                  channel(rows[hi], k) * (sy-lo)) for k in range(3))
                soft.append((x, y, *rgb))
    exact = len(points) >= 16
    if not exact:
        points = soft
    if len(points) < 16:
        raise ValueError(f"{icon}: insufficient glyph evidence")
    counts = collections.Counter(t[2:] for t in points)
    points.sort(key=lambda t: (counts[t[2:]], min(t[2:])))
    return tuple(points), (3 if exact else 28)


def locate(pixels, width, left, right, y, name):
    """Match only the button row, not navigation icons or similarly named text."""
    points, tolerance = template(name)
    best = (-1, 0, 0)
    for iy in range(y, y + 10):
        for ix in range(left, right - 15):
            offset = 3 * (iy * width + ix)
            hits = 0
            for index, (dx, dy, r, g, b) in enumerate(points):
                pixel = offset + 3 * (dy * width + dx)
                if (abs(pixels[pixel]-r) <= tolerance and abs(pixels[pixel+1]-g) <= tolerance
                        and abs(pixels[pixel+2]-b) <= tolerance):
                    hits += 1
                if index == 6 and hits < 4:
                    break
            if hits > best[0]:
                best = (hits, ix, iy)
    hits, x, y = best
    return {"asset": name, "x": x, "y": y, "matching_samples": hits, "samples": len(points),
            "tolerance": tolerance, "observed": hits >= .9 * len(points)}


def record(tag, exe, yara):
    route = (ROUTE[0], ("yara", "773:164", ROOT)) if yara else ROUTE
    cmd = [sys.executable, "-I", "-B", str(HERE / "gui_capture.py"), "rust", "binary",
           "--exe", str(exe), "--run-label", tag, "--same-path", "--require-native",
           "--ready-timeout", "90", "--wait", "1.15", "--child-timeout", "45"]
    if yara:
        cmd += ["--supplied-yara"]
    for step, gesture, guard in route:
        pause = 1.4 if step == "advanced" else 2.5 if step in ("die", "nfd") else 1.0
        cmd += ["--guard", f"{step}:{guard}", "--step", f"{step}:0:{gesture}:{pause}"]
        if step != "advanced":
            cmd += ["--await-child", step]
    subprocess.run(cmd, check=True, timeout=260, cwd=PROJECT, stdin=subprocess.DEVNULL,
                   creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", required=True, type=label)
    parser.add_argument("--exe", type=Path, help="Record a fresh local GUI before verification")
    parser.add_argument("--yara", action="store_true", help="Separate supplied-rule YARA toolbar")
    args = parser.parse_args()
    folder = f"rust-binary-{args.label}" + ("-supplied" if args.yara else "")
    if args.exe:
        if (BASE / folder).exists():
            raise ValueError("Choose a fresh run label")
        with snapshot(args.exe) as (exe, digest):
            record(args.label, exe, args.yara)
    else:
        digest = None
    data = json.loads((BASE / folder / "capture.json").read_text(encoding="utf-8"))
    known = hashlib.sha256(bytes(range(256)) * 4).hexdigest()
    if (data["fixture"] != "binary" or data["profile"] != "rust" or data["data_sha256"] != known
            or data["shared_test_path"] != f"paired/{known[:12]}/binary.bin" or data.get("dialog")
            or digest and digest != data["exe_sha256"]
            or any(data["viewport"][k] != 1 for k in ("native_pixels_per_point", "pixels_per_point", "zoom_factor"))):
        raise ValueError("Unexpected client, input or binary")
    report = {"exe_sha256": data["exe_sha256"], "folder": folder, "steps": {}}
    expected = {"advanced": EXPECTED["advanced"], "yara": [(39, ("Save", "Search"))]} if args.yara else EXPECTED
    seen = set()
    count = matched = 0
    for step, rows in expected.items():
        window = data["observations"][step][0]
        if (window["dpi"] != 96 or not window["enabled"]
                or (step == "advanced" and not window["title"].startswith("BinaryFacet v0.1.0"))
                or (step != "advanced" and window["title"] != "Binary")):
            raise ValueError(f"{step}: wrong active client")
        names = [name for name in data["frame_steps"][step]
                 if data["native_frames"][name]["size"] == window["client"]]
        if len(names) != 1 or names[0] in seen:
            raise ValueError(f"{step}: expected exactly one fresh active-client framebuffer")
        seen.add(names[0])
        meta, rgb = confirmed(f"{folder}/{names[0]}")
        w, h = meta["size"]
        if meta["size"] != window["client"] or h < 190:
            raise ValueError(f"{step}: bad raster size")
        hits = []
        for y, row in rows:
            x, stop = (8, 820) if step == "advanced" else (239, w - 11)
            for icon in row:
                item = locate(rgb, w, x, stop, y, icon)
                hits.append(item)
                if item["observed"]:
                    x = item["x"] + 16
                matched += int(item["observed"])
                count += 1
        report["steps"][step] = {"image": meta, "hits": hits}
        print(step, " ".join(f"{e['asset']}:{e['matching_samples']}/{e['samples']}" for e in hits), flush=True)
    report.update(matched=matched, count=count)
    target = BASE / ("icons-" + folder + ".json")
    if target.is_symlink() or target.resolve().parent != BASE.resolve():
        raise ValueError("Invalid report destination")
    target.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(report["exe_sha256"], f"{matched}/{count} stock glyphs observed")
    return int(matched != count)


if __name__ == "__main__":
    sys.exit(main())
