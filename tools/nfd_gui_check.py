#!/usr/bin/env python3
"""Check displayed NFD fields on small inert documents against real 4.1 Qt observations.

This is a manual-transcript regression, not OCR, not raw CLI comparison and not
a comprehensive NFD corpus. The records omit offsets, which the UI does not show.
A literal Unknown row in the native UI is not a detection in the engine API.
"""
from pathlib import Path
import argparse
import json
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gui_capture as gui  # noqa: E402
import parity as source  # noqa: E402

EXPECTED = {
    "java": [],
    "macho": [["Operation system", "Mac OS X", "10.4-10.14", "X86_64, 64-bit, OBJECT"],
              ["Compiler", "clang", "", ""], ["Language", "C/C++", "", ""]],
    "text": [["Format", "Plain text", "", "LF"]],
}


# Transcribed from tools/results/gui/reference-<fixture>-nfd/result-0.png.
# Regenerate native frames with gui_reference_batch.py primary / extended / mobile.
ADDITIONAL = {
    "pe32": [["Operation system", "Windows", "XP", "I386, 32-bit, DLL"]],
    "pe64": [["Operation system", "Windows", "Server 2003", "AMD64, 64-bit, DLL"]],
    "elf64": [],
    "elfcomment": [["Operation system", "Unix", "0", "AMD64, 64-bit, REL"],
                   ["Compiler", "clang", "18.1.0", ""], ["Language", "C/C++", "", ""]],
    "zip": [["Format", "ZIP", "", "1 records inspected, Declared minimum reader version: 2.0 (inspected entries)"]],
    "jar": [["Operation system", "Unknown", "", "NOEXEC, Data, Archive"],
            ["Format", "ZIP", "", "2 records inspected, Declared minimum reader version: 2.0 (inspected entries)"]],
    "gz": [["Format", "GZIP", "", ""]],
    "pdf": [["Format", "PDF", "1.4", ""], ["Format", "Plain text", "", "LF"]],
    "rtf": [["Format", "Plain text", "", "LF"], ["Format", "Rich Text Format", "", ""]],
    "json": [["Format", "Plain text", "", "LF"]],
    "png": [["Format", "PNG", "", "789x90"]],
    "gif": [["Format", "GIF", "", ""]],
    "jpeg": [["Format", "JPEG", "", ""]],
    "bmp": [["Format", "Windows Bitmap", "3", ""]],
    "wav": [["Format", "WAV", "", ""]],
    "dex": [["Operation system", "Android", "4.0.1-4.0.2", "Dalvik, 32-bit, Main module"],
            ["Compiler", "DexMerge", "", ""], ["Compiler", "dx", "", ""],
            ["Tool", "Android SDK", "API 14", ""]],
    "apk": [["Operation system", "Android", "", "Universal, Data, Package"],
            ["Format", "ZIP", "", "2 records inspected, Declared minimum reader version: 2.0 (inspected entries)"],
            ["Language", "Java", "", ""]],
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, default=source.RUST / "binaryfacet-cli.exe")
    parser.add_argument("--extended", action="store_true", help="Check all twenty observed NFD fixtures")
    parser.add_argument("--require-captures", action="store_true", help="Require locally recorded reference frames")
    args = parser.parse_args()
    binary = args.exe.resolve(strict=True).read_bytes()
    report = {"candidate": source.sha(binary), "reference": gui.REF_GUI_HASH, "cases": {}}
    print("Candidate", report["candidate"], flush=True)
    with tempfile.TemporaryDirectory(prefix="strata-fixtures-", dir=source.HERE) as temp:
        base = Path(temp)
        candidate = base / args.exe.name
        candidate.write_bytes(binary)
        del binary
        cases = {**EXPECTED, **ADDITIONAL} if args.extended else EXPECTED
        for key, expected in cases.items():
            name, payload = gui.fixture(key)
            target = base / name
            target.write_bytes(payload)
            evidence = gui.OUT / f"reference-{key}-nfd" / "capture.json"
            if args.require_captures and not evidence.is_file():
                raise ValueError(f"{key}: no local reference evidence")
            if evidence.exists():
                raw = json.loads(evidence.read_text(encoding="utf-8"))
                frame = raw["observations"]["result"][0]
                if (raw["exe_sha256"] != gui.REF_GUI_HASH or raw["data_sha256"] != source.sha(payload)
                        or frame["sha256"] != source.sha((evidence.parent / frame["file"]).read_bytes())
                        or frame.get("colors", 0) <= 3):
                    raise ValueError(f"{key}: inconsistent native evidence")
            result = source.run_json(candidate, ["--native-json", "--nfd", "--no-analysis", target], base, 60)
            found = [[m[k] for k in ("kind", "name", "version", "info")] for m in result["nfd"]]
            report["cases"][key] = {
                "data_sha256": source.sha(payload), "matches": found == expected, "expected": expected,
                "received": found, "native_artifact_present": evidence.exists(),
                "offsets_unscored": [m.get("offset") for m in result["nfd"]],
            }
            print(key, "matched" if found == expected else "DIFF", json.dumps(found), flush=True)
    matches = sum(item["matches"] for item in report["cases"].values())
    report["summary"] = {"matches": matches, "total": len(cases)}
    print(f"NFD field transcripts: {matches}/{len(cases)}")
    name = "nfd-gui-extended.json" if args.extended else "nfd-gui-check.json"
    source.write_json(source.OUT / name, report)
    return int(not all(item["matches"] for item in report["cases"].values()))


if __name__ == "__main__":
    sys.exit(main())
