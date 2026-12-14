#!/usr/bin/env python3
"""Compare two actual GUI captures, using RGB bytes without resizing or masking.

The candidate can be a real GPU screenshot. Deliberately rejects a flat bitmap
e.g. a failed PrintWindow on OpenGL. This script never modifies either image.
Pass paths relative to tools/results/gui, with each capture next to its manifest.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
import zlib

BASE = Path(__file__).resolve().parent / "results" / "gui"


def confirmed(relative):
    path = (BASE / relative).resolve(strict=True)
    if not path.is_relative_to(BASE.resolve()) or path.suffix.lower() != ".png":
        raise ValueError(f"{relative}: expected PNG in tools/results/gui")
    report = json.loads((path.parent / "capture.json").read_text(encoding="utf-8"))
    data = path.read_bytes()
    if len(data) > 64 * 1024 * 1024:
        raise ValueError("Oversized PNG")
    native = report.get("native_frames", {}).get(path.name)
    if native:
        record = native
    else:
        record = next((w for entries in report["observations"].values()
                       for w in entries if w.get("file") == path.name), {})
    digest = hashlib.sha256(data).hexdigest()
    if record.get("sha256") != digest:
        raise ValueError(f"{relative}: stale or unrecorded frame")
    rendered, rgb = decode(data)
    if list(rendered) != record.get("client", record.get("size")):
        raise ValueError(f"{relative}: dimensions don't match recorded metadata")
    if len(set(rgb)) < 4:
        raise ValueError(f"{relative}: flat image, not a usable capture")
    return ({"path": path.relative_to(BASE.resolve()).as_posix(), "sha256": digest,
             "exe_sha256": report["exe_sha256"], "data_sha256": report.get("data_sha256"),
             "size": list(rendered)}, rgb)


def decode(data):
    """Read the specific non-interlaced RGB/RGBA 8-bit outputs of our captures."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("Not a PNG")
    pos = 8
    compressed = bytearray()
    header = None
    finished = False
    while pos < len(data):
        length, kind = struct.unpack_from(">I4s", data, pos)
        pos += 8
        block = data[pos:pos + length]
        pos += length
        checksum, = struct.unpack_from(">I", data, pos)
        pos += 4
        if zlib.crc32(kind + block) != checksum:
            raise ValueError("Bad PNG CRC")
        if kind == b"IHDR":
            header = struct.unpack(">IIBBBBB", block)
        elif kind == b"IDAT":
            compressed.extend(block)
        elif kind == b"IEND":
            finished = True
            break
    if not header or not finished or pos != len(data):
        raise ValueError("Invalid PNG framing")
    width, height, depth, mode, compression, filtering, interlace = header
    if (depth != 8 or mode not in (2, 6) or compression or filtering or interlace or
            not (0 < width * height <= 12_000_000)):
        raise ValueError("Unsupported screenshot layout")
    bpp = 3 if mode == 2 else 4
    stride = width * bpp
    expected = height * (1 + stride)
    decomp = zlib.decompressobj()
    raw = decomp.decompress(bytes(compressed), expected + 1)
    if len(raw) != expected or not decomp.eof or decomp.unused_data:
        raise ValueError("Bad PNG stream length")
    output = bytearray()
    prior = bytes(stride)
    for iy in range(height):
        offset = iy * (stride + 1)
        kind = raw[offset]
        row = bytearray(raw[offset + 1:offset + 1 + stride])
        if kind not in (0, 1, 2, 3, 4):
            raise ValueError("Unknown row filter")
        if kind:
            for i, original in enumerate(row):
                left = row[i-bpp] if i >= bpp else 0
                above = prior[i]
                if kind == 1:
                    predictor = left
                elif kind == 2:
                    predictor = above
                elif kind == 3:
                    predictor = (left + above) // 2
                else:
                    tl = prior[i-bpp] if i >= bpp else 0
                    a = abs(above - tl)
                    b = abs(left - tl)
                    c = abs(left + above - 2*tl)
                    predictor = left if a <= b and a <= c else above if b <= c else tl
                row[i] = (original + predictor) & 255
        if mode == 6:
            # Eguilib may carry alpha. Compare the rendered RGB channels;
            # report non-opaque surfaces rather than assuming a background.
            if row[3::4] != b"\xff" * width:
                raise ValueError("Non-opaque screenshot; RGB equivalence is ambiguous")
            pixels = bytearray(width * 3)
            for i in range(3):
                pixels[i::3] = row[i::4]
            output.extend(pixels)
        else:
            output.extend(row)
        prior = row
    return (width, height), bytes(output)


def count(a, b, stride, rect):
    x0, y0, x1, y1 = rect
    pixels = (x1 - x0) * (y1 - y0)
    different = 0
    delta = 0
    first = None
    for y in range(y0, y1):
        beg = 3 * (y * stride + x0)
        end = 3 * (y * stride + x1)
        if a[beg:end] == b[beg:end]:
            continue
        for i in range(beg, end, 3):
            if a[i:i+3] != b[i:i+3]:
                if first is None:
                    first = [i // 3 % stride, y, a[i:i+3].hex(), b[i:i+3].hex()]
                different += 1
                delta += abs(a[i]-b[i]) + abs(a[i+1]-b[i+1]) + abs(a[i+2]-b[i+2])
    return {"pixels": pixels, "different_rgb": different, "percent_different": round(different*100/pixels, 4),
            "mean_absolute_channel_difference": round(delta/(pixels*3), 5), "first": first}


def compare(left, right, regions=False):
    a, left_bytes = confirmed(left)
    b, right_bytes = confirmed(right)
    if a["data_sha256"] != b["data_sha256"]:
        raise ValueError("Different input fixtures")
    result = {"reference": a, "candidate": b, "identical_rgb": False}
    if a["size"] != b["size"]:
        result["difference"] = "Client sizes differ. No resizing or cropping."
        return result
    width, height = a["size"]
    result["full_client"] = count(left_bytes, right_bytes, width, (0, 0, width, height))
    result["identical_rgb"] = result["full_client"]["different_rgb"] == 0
    if regions and (width, height) == (942, 500):
        # Advisory regions to locate discrepancies only. The test condition
        # remains the entire client, including path, timing, focus and cursor.
        boxes = {"filename": (0, 0, width, 61), "rail": (823, 61, width, height),
                 "type": (0, 61, 823, 120), "content": (0, 120, 823, 435),
                 "bottom": (0, 435, 823, height)}
        result["regions"] = {name: count(left_bytes, right_bytes, width, box)
                             for name, box in boxes.items()}
        assert sum(r["different_rgb"] for r in result["regions"].values()) == result["full_client"]["different_rgb"]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference")
    parser.add_argument("candidate")
    parser.add_argument("--regions", action="store_true")
    args = parser.parse_args()
    result = compare(args.reference, args.candidate, args.regions)
    print(json.dumps(result, indent=2))
    return int(not result["identical_rgb"])


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, KeyError, ValueError, struct.error, zlib.error) as exc:
        print(f"gui_compare: {exc}", file=sys.stderr)
        sys.exit(2)
