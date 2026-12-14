#!/usr/bin/env python3
"""Aggregate calibrated, full-client Binary results; never a compatibility score.

Pass the labels of gui_binary.py recordings made from ONE executable.
Re-evaluate 'gui_binary.py --early' first. A valid before/after comparison
requires all 15 pre-round frames, identical reference PNG hashes, same
fixture hashes, same test paths, unscaled 96 DPI, verified foreground
title/size, and a fresh candidate framebuffer for each compared step.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gui_workflows as wf  # noqa: E402
from gui_compare import BASE, count, confirmed  # noqa: E402


def read(label):
    if not label.isascii() or not label.isalnum() or len(label) > 24:
        raise ValueError("Invalid run label")
    path = BASE / f"binary-{label}.json"
    if path.is_symlink() or not path.resolve().is_relative_to(BASE.resolve()):
        raise ValueError("Invalid evidence link")
    return json.loads(path.read_bytes())


def verified(png):
    path = (BASE / png["path"]).resolve(strict=True)
    if not path.is_relative_to(BASE.resolve()) or path.suffix != ".png":
        raise ValueError("Expected local test image")
    if hashlib.sha256(path.read_bytes()).hexdigest() != png["sha256"]:
        raise ValueError(f"{path.name}: the frame changed since measurement")


def inspect(frame):
    # This optional region is the 26 complete visible data rows only, NOT
    # a substitute for the full-frame comparison recorded above.
    a, left = confirmed(frame["reference_png"]["path"])
    b, right = confirmed(frame["candidate_png"]["path"])
    if a["size"] != b["size"] or a["size"] != [1363, 653]:
        raise ValueError("The supplementary region requires a native 1363x653 client")
    rects = {
        "header": (0, 0, 1363, 39),
        "navigation": (0, 39, 239, 653),
        "tools_headers_filters": (239, 39, 1363, 117),
        "body_26_full_rows": (239, 117, 1337, 611),
        "vertical_scroll": (1337, 117, 1363, 611),
        "partial_row_status": (239, 611, 1363, 653),
    }
    out = {k: {"rect": v, **count(left, right, 1363, v)} for k, v in rects.items()}
    for key in ("pixels", "different_rgb"):
        if sum(r[key] for r in out.values()) != frame["rgb"][key]:
            raise ValueError("Supplementary measurements do not sum to the original full client")
    return out


def summarize(labels):
    base = read("early")["captures"]
    after = {}
    warnings = {}
    sources = {}
    for label in labels:
        data = read(label)
        if not data["completed"]:
            raise ValueError(f"{label}: still recording")
        if data["errors"]:
            warnings[label] = list(data["errors"])
        for name, result in data["captures"].items():
            if name in after:
                raise ValueError("Duplicate case " + name)
            if not result["same_test_path"] or result["reference_sha256"] != wf.owners.QT:
                raise ValueError(f"{name}: mismatched baseline")
            after[name] = result
            sources[name] = label
    hashes = {x["candidate_sha256"] for x in after.values()}
    if len(hashes) != 1:
        raise ValueError("Separate executable revisions cannot be combined")
    output = {"candidate_sha256": hashes.pop(), "reference_sha256": wf.owners.QT,
              "archive_sha256": base["mixed"]["candidate_sha256"], "by_case": sources,
              "measured": wf.summarize(after), "invalid_cases": warnings,
              "comparison": {}, "detail": {}}
    raw_old, raw_new, total = 0, 0, 0
    for case, before in base.items():
        now = after[case]
        if before["data_sha256"] != now["data_sha256"] or not before["same_test_path"]:
            raise ValueError("Fixture changed")
        for key, old in before["frames"].items():
            new = now["frames"][key]
            if not new["same_title_size_dpi"] or not old["same_title_size_dpi"]:
                raise ValueError(f"{case}/{key}: cannot compare different active windows")
            if old["reference_png"]["sha256"] != new["reference_png"]["sha256"]:
                raise ValueError(f"{case}/{key}: different reference frame")
            for png in (old["reference_png"], old["candidate_png"], new["candidate_png"]):
                verified(png)
            old_n, new_n = old["rgb"]["different_rgb"], new["rgb"]["different_rgb"]
            count_n = old["rgb"]["pixels"]
            if new["rgb"]["pixels"] != count_n:
                raise ValueError("Frame dimensions changed")
            output["comparison"][case + "/" + key] = {
                "pixels": count_n, "before": old_n, "after": new_n,
                "before_percent": old["rgb"]["percent_different"],
                "after_percent": new["rgb"]["percent_different"],
                "reference": old["reference_png"]["path"], "previous": old["candidate_png"]["path"],
                "current": new["candidate_png"]["path"],
            }
            raw_old += old_n
            raw_new += new_n
            total += count_n
    if len(output["comparison"]) != 15 or total != 6929248 or raw_old != 2104474:
        raise ValueError("Pre-round control measurements do not match")
    output["full_client_15"] = {"pixels": total, "before": raw_old, "after": raw_new,
                                 "before_percent": 100 * raw_old / total,
                                 "after_percent": 100 * raw_new / total,
                                 "percent_fewer_unequal_pixels": 100 * (1 - raw_new / raw_old)}
    # The older QA executable had no resize-only capture signal. Its direct
    # Strings comparison therefore resizes the same owned dialog at first
    # appearance. No navigation was used to obtain this extra old frame.
    # This independent angle is NOT counted a second time in the 15 sample.
    old_folder = "rust-mixedbinary-bindirectearly"
    witness = wf.owners.read(old_folder)
    original = wf.owners.read(after["mixed"]["reference"])
    direct = after["mixed"]["frames"]["desired"]
    assert_stock = (original["shared_test_path"] == witness["shared_test_path"]
                    and witness["exe_sha256"] == output["archive_sha256"]
                    and witness["first_inspector_client"] == [815, 486]
                    and witness["requested_inspector"] == [1363, 653]
                    and witness["frame_steps"]["open"] == ["native-client-dialog-1.png"]
                    and wf.identity(witness["observations"]["open"][0]) == ["Binary", [1363, 653], 96])
    if not assert_stock or not direct["same_title_size_dpi"]:
        raise ValueError("Invalid direct pre-resize witness")
    prior = wf.pixels.compare(direct["reference_png"]["path"], old_folder + "/native-client-dialog-1.png")
    verified(direct["candidate_png"])
    if prior["reference"]["sha256"] != direct["reference_png"]["sha256"]:
        raise ValueError("Direct Qt frame changed")
    output["direct_1363_653"] = {
        "pixels": direct["rgb"]["pixels"],
        "before": prior["full_client"]["different_rgb"], "after": direct["rgb"]["different_rgb"],
        "before_percent": prior["full_client"]["percent_different"],
        "after_percent": direct["rgb"]["percent_different"],
        "reference": direct["reference_png"]["path"], "previous": prior["candidate"]["path"],
        "current": direct["candidate_png"]["path"],
    }
    output["detail"]["previous_after_navigation"] = inspect(base["mixed"]["frames"]["strings"])
    for case, step in (("mixed", "desired"), ("mixed", "strings"), ("livedata", "filtered"),
                       ("livedata", "search"), ("regex", "scan")):
        row = after.get(case, {}).get("frames", {}).get(step, {})
        if row.get("rgb"):
            output["detail"][case + "/" + step] = inspect(row)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("labels", nargs="+")
    args = parser.parse_args()
    output = summarize(args.labels)
    path = BASE / ("binary-measures-" + args.labels[0] + ".json")
    if path.is_symlink() or not path.resolve().is_relative_to(BASE.resolve()):
        raise ValueError("Invalid report destination")
    path.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(output["candidate_sha256"])
    print("Matched before/after sample:", output["full_client_15"])
    print("Observed (including extra cases):", output["measured"])
    print("Invalid extra cases:", output["invalid_cases"])
    print("Direct opening:", output["direct_1363_653"])
    print("Unchanged reference frame after navigation:", output["comparison"]["mixed/strings"])
    for name, detail in output["detail"].items():
        print(name, "unequal pixels across complete table rows:", detail["body_26_full_rows"]["different_rgb"])
    return 2 if output["invalid_cases"] else int(bool(output["full_client_15"]["after"]))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, KeyError, ValueError, RuntimeError) as exc:
        print("Invalid paired measurements:", exc, file=sys.stderr)
        sys.exit(2)
