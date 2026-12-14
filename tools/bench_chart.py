#!/usr/bin/env python3
"""Render measured median-latency ratios as a GitHub-friendly local SVG."""
from __future__ import annotations

import argparse
import html
import json
import math
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rows", type=Path, help="List with label, die_ms and binaryfacet_ms")
    parser.add_argument("output", type=Path)
    opt = parser.parse_args()
    rows = json.loads(opt.rows.read_bytes())
    if not 1 <= len(rows) <= 12:
        raise ValueError("use one to twelve measured ratios")
    h = 132 + len(rows) * 28
    center = 636
    step = 60
    low, high = 396, 876
    data = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="1040" height="{h}" viewBox="0 0 1040 {h}" role="img" aria-labelledby="t d">',
        '<title id="t">BinaryFacet benchmark: median latency against Detect It Easy</title>',
        '<desc id="d">A log-scale comparison. Rates above one mean BinaryFacet took less time. Rates below one mean it took longer.</desc>',
        f'<rect x="1" y="1" width="1038" height="{h-2}" rx="16" fill="#121c2d" stroke="#30455b"/>',
        '<text x="34" y="46" fill="#edf6ff" font-family="system-ui,Segoe UI,sans-serif" font-size="24" font-weight="700">Same workload. Measured latency.</text>',
        '<text x="34" y="76" fill="#aec5db" font-family="system-ui,Segoe UI,sans-serif" font-size="14">DiE median / BinaryFacet median · logarithmic scale · larger is faster</text>',
    ]
    for power in range(-4, 5):
        x = center + step * power
        color = "#7e9ab3" if power == 0 else "#33475c"
        data.append(f'<path d="M{x} 93V{h-28}" stroke="{color}" stroke-width="1"/>')
        if power in (-4, -2, 0, 2, 4):
            value = f"{2**power:g}×"
            data.append(f'<text x="{x}" y="{h-11}" text-anchor="middle" fill="#b5c9db" font-family="Consolas,monospace" font-size="12">{value}</text>')
    for i, row in enumerate(rows):
        value = row["die_ms"] / row["binaryfacet_ms"]
        if not math.isfinite(value) or value <= 0:
            raise ValueError(f"unmeasured ratio at result {i}")
        y = 110 + 28*i
        end = min(high, max(low, center + step*math.log2(value)))
        color = "#85e0d1" if value >= 1 else "#ffa891"
        name = html.escape(row["label"])
        data.append(f'<text x="34" y="{y+4}" fill="#f3f8ff" font-family="system-ui,Segoe UI,sans-serif" font-size="15">{name}</text>')
        data.append(f'<line x1="{center}" x2="{end:.2f}" y1="{y}" y2="{y}" stroke="{color}" stroke-width="6" stroke-linecap="round"/>')
        data.append(f'<circle cx="{end:.2f}" cy="{y}" r="5" fill="{color}"/>')
        data.append(f'<text x="990" y="{y+4}" fill="{color}" text-anchor="end" font-family="Consolas,monospace" font-size="16">{value:.2f}×</text>')
    data.append("</svg>")
    opt.output.write_text("\n".join(data)+"\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
