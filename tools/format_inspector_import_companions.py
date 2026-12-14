#!/usr/bin/env python3
"""Independent sibling inspector checks using the original Advanced buttons.

Run: python -I -B tools/format_inspector_import_companions.py --group primary
     --label peer01 --exe target/debug/binaryfacet-gui.exe

Only generated inert data and test-owned clients. No dump, save, copy, editor,
external lookup, physical keyboard/mouse or activating the private desktop.
Uses the same strict client and framebuffer validations as gui_workflows.py.
"""
from pathlib import Path
import argparse
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gui_workflows as wf
from gui_workflows import Step, Case, ROOT

DEFAULT = "Binary:815x486"
WIDE = "Binary:1363x653"


def client(name, x, y, expected=DEFAULT):
    return Step(name, x, y, expected, 1.2)


def route(reference, position, *checks, group="primary", fixture="binary"):
    steps = (Step("adv", 837, 78, ROOT, 2.0), Step("open", *position, ROOT, 1.3), *checks)
    return Case(group, fixture, reference, steps, tuple(s.name for s in steps[1:]))


HEX = (587, 136)
MAP = (454, 136)
EXTRACTOR = (705, 164)
LARGE = client("large", "resize", "1363x653")
CASES = {
    "hex": route("hexcmp1", HEX, client("select", 488, 241)),
    "map": route("mapbase", MAP, LARGE,
                 client("wide", "resize", "1548x700", WIDE),
                 client("narrow", "resize", "780x450", "Binary:1548x700")),
    "extractor": route("binmode", EXTRACTOR),
    "hexrelative": route("hexloc", HEX, client("relative", "double", "275,237"), group="detail"),
    "maplarger": route("maplarger", MAP, LARGE, fixture="mixedbinary", group="detail"),
    "mapcontrol": route("mapcontrol", MAP, client("radio", 246, 108),
                        client("check", 498, 50), client("table", 670, 125), group="detail"),
    "mapreader": route("mapreader", MAP, client("hexsel", 438, 389),
                       client("wheel", "wheeldown", "389,412"), client("go", 531, 79), group="detail"),
    "extractmode": route("binmode", EXTRACTOR, client("mode", 345, 80), group="popup"),
    "extractoptions": route("binoptions", EXTRACTOR, client("options", 700, 78), group="popup"),
}


def main():
    status = wf.main(CASES, description=__doc__, prefix="importcompanions")
    if status == 2:
        return status
    labels = argparse.ArgumentParser(add_help=False)
    labels.add_argument("--label", required=True)
    label = labels.parse_known_args()[0].label
    report = json.loads((wf.pixels.BASE / f"importcompanions-{label}.json").read_text(encoding="utf-8"))
    for name, run in report["captures"].items():
        if not run["same_test_path"]:
            print(name, "unpaired paths")
            status = 2
        for tag, frame in run["frames"].items():
            if "rgb" not in frame:
                print(name, tag, frame.get("issue", "no comparable frame"))
                if frame["same_title_size_dpi"]:
                    status = 2
                continue
            print(name, tag, frame["rgb"]["percent_different"], "% different",
                  "MAE", frame["rgb"]["mean_absolute_channel_difference"])
            if name.startswith("hex") and frame["candidate"][0] == ["Binary", [815, 486], 96]:
                _, first = wf.pixels.confirmed(frame["reference_png"]["path"])
                _, second = wf.pixels.confirmed(frame["candidate_png"]["path"])
                crop = wf.pixels.count(first, second, 815, (239, 97, 804, 448))
                print("   byte region", crop["percent_different"], "% different",
                      "MAE", crop["mean_absolute_channel_difference"])
    return status


if __name__ == "__main__":
    sys.exit(main())
