#!/usr/bin/env python3
"""Windows desktop Binary inspector checks, always against the original GUI.

Typical invocation from the Rust project:
  python -I -B tools/gui_binary.py --label scan01 --group strings --exe target/debug/binaryfacet-gui.exe
Use a project-local gui-capture binary and a new label. Omit --exe to
re-evaluate existing observations. --early re-evaluates the two pre-round
recordings at their original paths. A different rendered image is a difference
even where the window layout looks similar. Exit 0: exact observed match;
1: measured differences; 2: invalid/incomplete evidence. Do not equate any
single panel's pixels with overall compatibility.

Static, generated data only. The probes do not click VirusTotal, visit any URL,
invoke editors, dump payloads, change the input, or save to user locations.
"""
from pathlib import Path
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gui_workflows as wf  # noqa: E402
from gui_workflows import Case, Step, ADV, ROOT  # noqa: E402

DEFAULT = "Binary:815x486"
WIDE = "Binary:1363x653"
ALERT = "Error:500x102"
SEARCH = "Search:520x306"


def panel(name, x, y, window=DEFAULT, pause=1.05):
    return Step(name, x, y, window, pause, await_frame=name in {
        "desired", "wide", "normal", "strings", "info", "hex", "hash", "visualization",
        "map", "entropy", "extractor", "nfd", "die", "back", "forward",
    })


def case(group, left, xy, *steps, document="binary"):
    actions = (ADV, Step("open", *xy, ROOT, 1.15), *steps)
    return Case(group, document, left, actions, tuple(s.name for s in actions if s.name != "adv"))


STRINGS = (642, 134)
BINARY = (25, 201)
FIND = (534, 164)
RESIZE = panel("desired", "resize", "1363x653", DEFAULT, 1.4)
WIDEN = panel("wide", "resize", "1363x653", DEFAULT, 1.4)
# Use a second interior point of the same Strings button: on an isolated
# desktop, repeating identical mouse coordinates can suppress WM_MOUSEMOVE.
REOPEN = panel("reopen", 637, 137, ROOT, 2.2)
MENU = (
    ("info", 44, 47), ("visualization", 62, 122), ("hex", 48, 137),
    ("disasm", 53, 152), ("hash", 45, 167), ("strings", 54, 182),
    ("signatures", 62, 197), ("map", 66, 212), ("entropy", 58, 227),
    ("extractor", 62, 242), ("search", 49, 257),
)
CASES = {
    # Probe Links on a known non-executable 128 KiB fixture after resizing.
    # Fresh inputs have identical absolute paths and digests for Qt and Rust.
    "mixed": case("strings", "binpair", STRINGS, RESIZE, panel("info", 45, 47, WIDE),
                  panel("strings", 54, 182, WIDE, 1.45), document="mixedbinary"),
    "links": case("strings", "binwide", STRINGS, RESIZE, panel("links", 748, 50, WIDE),
                  panel("search", 1320, 50, WIDE, 1.55), document="mixedbinary"),
    "sizes": case("strings", "binchecks", STRINGS, WIDEN,
                  panel("normal", "resize", "815x486", WIDE, 1.25),
                  panel("closed", "close", 0, DEFAULT, 1.3), REOPEN),
    "utf8": case("strings", "binwide", STRINGS, RESIZE, document="mixedstrings"),
    "livedata": case("table", "nativekbd", STRINGS, RESIZE, panel("filter", 789, 104, WIDE),
                     panel("filtered", "filtertext", "inert", WIDE, 1.4), panel("clear", 1320, 104, WIDE, 1.5),
                     panel("links", 748, 50, WIDE), panel("search", 1320, 50, WIDE, 1.6), document="mixedbinary"),
    "filter": case("table", "binfilter", STRINGS, RESIZE, panel("filter", 789, 104, WIDE),
                   panel("filtered", "filtertext", "inert", WIDE), panel("sorted", 799, 82, WIDE),
                   document="mixedbinary"),
    "regex": case("table", "binregex", STRINGS, RESIZE, panel("regex", 850, 51, WIDE),
                  panel("regexentry", 1006, 52, WIDE), panel("expression", "filtertext", "QA", WIDE),
                  panel("scan", 1321, 51, WIDE, 1.65), document="mixedbinary"),
    "order": case("table", "binsort", STRINGS, RESIZE, panel("offset", 313, 81, WIDE),
                  panel("offset2", 312, 79, WIDE), panel("rows", 901, 128, WIDE),
                  panel("down", "key", "down", WIDE), panel("context", "right", "768,146", WIDE),
                  document="mixedbinary"),
    "menu": case("pages", "binmenu", BINARY, *(panel(*step) for step in MENU)),
    "toolbar": case("history", "bintoolbar", STRINGS, WIDEN, panel("info", 44, 47, WIDE),
                    panel("back", 78, 22, WIDE), panel("forward", 104, 22, WIDE),
                    panel("strings", 52, 182, WIDE), panel("reload", 38, 22, WIDE)),
    "engines": case("engines", "binengines", BINARY, panel("nfd", 98, 63, DEFAULT, 1.55),
                    panel("die", 85, 78, DEFAULT, 1.55)),
    "yara": case("alerts", "binyaraview", BINARY, panel("yara", 72, 93, DEFAULT, 1.5),
                 panel("ok1", 443, 78, ALERT, 1.2), panel("ok2", 427, 76, ALERT, 1.2),
                 panel("ok3", 450, 77, ALERT, 1.5)),
    **{key: case("search", "bin" + key, FIND, panel(key, x, 50)) for key, x in
       (("string", 514), ("signature", 570), ("value", 632))},
    "encoding": case("search", "binencoding", FIND, panel("string", 514, 50), panel("encoding", 485, 107, SEARCH)),
    "type": case("search", "bintype", FIND, panel("value", 632, 50), panel("type", 485, 56, SEARCH)),
    "visualization": case("controls", "binviz", (453, 163), panel("schema", 328, 90), panel("methods", 680, 51)),
    **{key: case("controls", "bin" + key, button, panel(key, x, y)) for key, button, x, y in (
        ("category", (39, 134), 520, 50), ("format", (39, 134), 690, 50),
        ("method", (590, 164), 702, 50), ("range", (590, 164), 540, 50),
        ("mode", (705, 164), 345, 80), ("options", (705, 164), 700, 78))},
}


def early():
    """Only score frames actually produced by the pre-round build.

    Resizes alone did not trigger a capture on that build, so the enlarged
    Strings frame is measured after Info -> Strings on both applications.
    """
    captures = {
        "mixed": wf.evaluate("reference-mixedbinary-binpair", "rust-mixedbinary-binbefore",
                             ("open", "info", "strings")),
        "menu": wf.evaluate("reference-binary-binmenu", "rust-binary-binoldmenu", CASES["menu"].outputs),
    }
    for key, result in captures.items():
        if not result["same_test_path"] or result["candidate_sha256"] != (
            "306bccf4f0803b6fbc346b8483b5b01d24b28f3e10b85ecd9ea20ad831cb1cb0"
        ):
            raise ValueError(f"{key}: wrong pre-round capture")
    report = {"captures": captures, "completed": True, "errors": {}, "summary": wf.summarize(captures)}
    path = wf.pixels.BASE / "binary-early.json"
    if path.is_symlink() or not path.resolve().is_relative_to(wf.PROJECT.resolve()):
        raise ValueError("Invalid evidence destination")
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(report["summary"])
    return int(any(not row[field] for capture in captures.values() for row in capture["frames"].values()
                   for field in ("same_stack", "same_enabled", "same_rgb")))


if __name__ == "__main__":
    if sys.argv[1:] == ["--early"]:
        try:
            sys.exit(early())
        except (OSError, KeyError, ValueError, RuntimeError) as err:
            print("Invalid archived capture:", err, file=sys.stderr)
            sys.exit(2)
    sys.exit(wf.main(CASES, description=__doc__, prefix="binary"))
