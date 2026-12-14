#!/usr/bin/env python3
"""Verify the offline source-only engine ZIP and generate a pinned mapping of
native files plus upstream Git links. This does not fetch or build submodules."""
import configparser
import csv
import json
from pathlib import Path
import sys
import zipfile

from parity import DB_REV, ENGINE_REV, HERE, git_blob, sha

EXPECTED_ARCHIVE = "e0a14ff1072977400f0681e2ad31d5f34f354c039e6e9fc677b8dea0972922f7"
ROOT = "https://github.com/horsicq/DIE-engine"


def coverage(path):
    if path == "dep/Detect-It-Easy":
        return ("runtime resources copied, not feature parity", "docs/RULES.md")
    if path in ("dep/Formats", "dep/XDEX", "dep/XPDF", "dep/XArchive"):
        return ("partial read-only parser", "src/formats/; src/archive.rs")
    if path in ("dep/die_script", "dep/XScanEngine", "dep/StaticScan"):
        return ("Rust signature host and compatibility layer; not a full Qt API translation", "src/signatures.rs; src/signatures/; src/lib.rs")
    if path == "dep/XYara":
        return ("alternative implementation", "src/yara.rs (YARA-X)")
    if path == "dep/XPEID":
        return ("partial compatibility", "src/peid.rs")
    if path in ("dep/XCapstone", "dep/XDisasmCore", "dep/XDisasmView"):
        return ("alternative implementation, limited architectures", "src/disassembly.rs")
    if path in ("dep/XHashWidget", "dep/XEntropyWidget", "dep/XHexView", "dep/XFileInfo"):
        return ("partial read-only equivalent", "src/analysis.rs; src/gui/")
    if path in ("dep/FormatWidgets", "dep/FormatDialogs", "dep/die_widget", "dep/XMemoryMapWidget",
                "dep/peid_widget", "dep/yara_widget", "dep/Controls"):
        return ("alternative UI, not a widget port", "src/gui/")
    if path.startswith("src/gui/") and path.endswith((".ui", ".cpp", ".h")):
        if any(s in path for s in ("desktopintegrationhelper", "dialogselectstyle")):
            return ("not mapped", "")
        return ("native Rust frontend, not a Qt widget translation", "src/gui/classic.rs; src/gui/; src/bin/binaryfacet-gui.rs")
    if path.startswith("src/console/") and path.endswith((".cpp", ".h")):
        return ("DiE byte-contract mode plus separate Rust JSON; see docs/COMPATIBILITY.md", "src/compat_cli.rs; src/compat_db.rs; src/main.rs")
    if path.startswith(("src/lite/", "src/updater/")) or path.startswith("dep/"):
        return ("not mapped", "")
    if path.endswith((".cpp", ".h", ".ui")):
        return ("not mapped", "")
    return ("asset, build, tests or documentation; no one-to-one mapping", "")


def main():
    directory = HERE / "reference"
    source = directory / f"DIE-engine-{ENGINE_REV}.zip"
    if sha(source.read_bytes()) != EXPECTED_ARCHIVE:
        raise ValueError("Pinned native source ZIP digest differs")
    manifest = json.loads((directory / "native-tree.json").read_text(encoding="utf-8-sig"))
    gitlinks = {x["path"]: x["sha"] for x in manifest if x["type"] == "commit"}
    blobs = {x["path"]: x["sha"] for x in manifest if x["type"] == "blob"}
    if (len(blobs), len(gitlinks), gitlinks["dep/Detect-It-Easy"]) != (434, 58, DB_REV):
        raise ValueError("Invalid pinned native Git tree")
    with zipfile.ZipFile(source) as z:
        prefix = source.stem + "/"
        actual = {i.filename.removeprefix(prefix): git_blob(z.read(i)) for i in z.infolist() if not i.is_dir()}
        if actual != blobs:
            raise ValueError("Archive content differs from original Git blobs")
        cfg = configparser.RawConfigParser()
        cfg.read_string(z.read(prefix + ".gitmodules").decode("utf-8-sig"))
        modules = {cfg[k]["path"]: cfg[k]["url"].removesuffix(".git") for k in cfg.sections()}
        if modules.keys() != gitlinks.keys():
            raise ValueError("Submodules do not match the recorded tree")
        if z.read(prefix + "release_version.txt").strip() != b"4.1.0":
            raise ValueError("Unexpected upstream version")
    with (HERE / "native-map.tsv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f, delimiter="\t", lineterminator="\n")
        writer.writerow(["path", "kind", "git_sha1", "status", "rust_counterpart", "source"])
        for entry in sorted(manifest, key=lambda x: x["path"]):
            path = entry["path"]
            url = (f"{modules[path]}/tree/{entry['sha']}" if path in gitlinks
                   else f"{ROOT}/blob/{ENGINE_REV}/{path}")
            writer.writerow([path, entry["type"], entry["sha"], *coverage(path), url])
    print(f"Verified {len(blobs)} source blobs and mapped {len(gitlinks)} exact Git submodule revisions.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        sys.exit(f"native-map: {exc}")
