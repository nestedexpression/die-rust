#!/usr/bin/env python3
"""Compare the actual Advanced > Memory map entry point to pinned Windows DiE.

From the Rust project, pass a fresh alphanumeric label and a project-local
gui-capture build. For example:
  python -I -B tools/gui_memory_map.py --label mem1 --exe target/debug/binaryfacet-gui.exe
Use --record-qt --qt-label qtmem1 to collect fresh Qt images as well.
Exit 0 = identical measurements, 1 = measured differences, 2 = invalid evidence.
This deliberately includes differences such as native versus in-client popups
and does not treat an unchanged capture stage as new image evidence. Only inert
data, read-only interactions and private, never-activated test desktops.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gui_workflows as wf  # noqa: E402
from gui_workflows import Case, Step  # noqa: E402

DEFAULT = "Binary:815x486"
LARGE = "Binary:1363x653"
WIDE = "Binary:1548x700"
ENTER = (Step("advanced", 837, 78), Step("open", 454, 136))
EXPAND = Step("large", "resize", "1363x653", DEFAULT, 1.2, True)


def route(reference, *actions, doc="binary"):
    steps = ENTER + actions
    return Case("memorymap", doc, reference, steps, tuple(s.name for s in steps[1:]))


CASES = {
    "geometry": route("mapbase", EXPAND,
                      Step("wide", "resize", "1548x700", LARGE, 1.2, True),
                      Step("narrow", "resize", "780x450", WIDE, 1.2, True)),
    "digits": route("maplarger", EXPAND, doc="mixedbinary"),
    "selection": route("mapcontrol",
                       Step("radio", 246, 108, DEFAULT, 1.1),
                       Step("check", 498, 50, DEFAULT, 1.1),
                       Step("table", 670, 125, DEFAULT, 1.1),
                       Step("context", "right", "670,125", DEFAULT, 0.75)),
    "follow": route("mapreader",
                    Step("hexsel", 438, 389, DEFAULT, 1.2),
                    Step("wheel", "wheeldown", "389,412", DEFAULT, 0.7),
                    Step("go", 531, 79, DEFAULT, 1.9)),
    "reset": route("mapgrid",
                   Step("pick", "double", "438,389", DEFAULT),
                   Step("check", 498, 50, DEFAULT),
                   Step("reset", 667, 50, DEFAULT)),
    "rva": route("mapbtn",
                 Step("focus", 246, 137, DEFAULT),
                 Step("go", 531, 137, DEFAULT, 1.7),
                 Step("back", 77, 20, DEFAULT)),
}

if __name__ == "__main__":
    sys.exit(wf.main(CASES, description=__doc__, prefix="memorymap"))
