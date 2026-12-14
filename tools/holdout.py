#!/usr/bin/env python3
"""Second independent set of inert, non-executable documents and objects.

This checks the unfiltered --json output for data not used to design the first
28-file suite. No fixture is run and no network or dynamic plug-in is required.
"""
from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import exact_cli as contract  # noqa: E402
import parity as source  # noqa: E402

BASELINE = source.HERE / "holdout-baseline.json"


def stored(entries):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        for name, value in entries.items():
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.create_system = 0
            archive.writestr(info, value)
    return data.getvalue()


def png_chunk(tag, body):
    return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body))


def monochrome_png():
    header = struct.pack(">IIBBBBB", 3, 2, 8, 0, 0, 0, 0)
    pixels = b"\x00\x00\x80\xff\x00\xff\x80\x00"
    block = (b"\x78\x01\x01" + struct.pack("<HH", len(pixels), 0xFFFF ^ len(pixels))
             + pixels + struct.pack(">I", zlib.adler32(pixels)))
    return (b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", header)
            + png_chunk(b"IDAT", block) + png_chunk(b"IEND", b""))


def holdout():
    text = "One, two, three.\nSecond line.\n" * 6
    paragraph = text.encode("ascii")
    yield "crlf.txt", paragraph.replace(b"\n", b"\r\n")
    yield "cr-only.txt", paragraph.replace(b"\n", b"\r")
    yield "unix.txt", paragraph
    yield "single-line.txt", b"Just a little string without a newline."
    yield "utf8.txt", ("Za\u017c\u00f3\u0142\u0107 g\u0119\u015bl\u0105 ja\u017a\u0144. \u96ea\n" * 3).encode()
    yield "bom.txt", b"\xef\xbb\xbf" + paragraph
    yield "bigendian.txt", b"\xfe\xff" + text.encode("utf-16be")
    yield "tabular.csv", b'name,number\r\n"January",31\r\n"February",28\r\n'
    yield "records.json", b'[\n  {"a": 1, "b": "left"},\n  {"a": 2, "b": "right"}\n]\n'
    yield "landing.html", b'<!DOCTYPE html>\n<html><head><title>Documents</title></head><body>Hi!</body></html>\n'
    yield "vector.svg", (b'<?xml version="1.0" encoding="UTF-8"?>\n'
                         b'<svg xmlns="http://www.w3.org/2000/svg" width="3" height="2">'
                         b'<rect width="3" height="2" fill="blue"/></svg>\n')
    yield "config.ini", b"[settings]\r\nfont=monospace\r\npalette=green\r\n"
    yield "article.md", b"# A document\n\nA small paragraph.\n\n- First\n- Second\n"
    yield "sample.rtf", b"{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Arial;}}\\f0\\fs20 Hello!\\par}\r\n"
    yield "pixels.png", monochrome_png()
    for logo in ("logo.png", "logo2.png"):
        yield logo, (source.SOURCE / "docs" / logo).read_bytes()
    yield "grayscale.pgm", b"P5\n2 2\n255\n\x00\xff\xff\x00"
    yield "palette.ppm", b"P6\n2 1\n255\n\xff\x00\x00\x00\x00\xff"
    yield "icon.ico", (struct.pack("<HHHBBBBHHII", 0, 1, 1, 3, 2, 0, 0, 1, 8, len(monochrome_png()), 22)
                       + monochrome_png())
    yield "stereo.wav", (b"RIFF" + struct.pack("<I", 292) + b"WAVEfmt " +
                         struct.pack("<IHHIIHH", 16, 1, 2, 44100, 176400, 4, 16) +
                         b"data" + struct.pack("<I", 256) + bytes(256))
    yield "note.pdf", (b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
                       b"2 0 obj\n<< /Type /Pages /Count 0 /Kids [] >>\nendobj\n"
                       b"trailer\n<< /Root 1 0 R /Size 3 >>\n%%EOF\n")
    yield "zero.zip", stored({})
    yield "article.zip", stored({"docs/notes.txt": paragraph, "docs/pixels.png": monochrome_png()})
    yield "resource.jar", stored({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\r\n\r\n",
                                  "notes.txt": paragraph})
    yield "document.odt", stored({"mimetype": b"application/vnd.oasis.opendocument.text",
                                  "content.xml": b'<?xml version="1.0"?>\n<document/>'})
    yield "sheet.xlsx", stored({"[Content_Types].xml": b"<Types/>", "_rels/.rels": b"<Relationships/>",
                                "xl/workbook.xml": b"<workbook/>"})
    yield "book.epub", stored({"mimetype": b"application/epub+zip",
                               "META-INF/container.xml": b"<container/>"})
    yield "manual.docx", stored({"[Content_Types].xml": b"<Types/>", "_rels/.rels": b"<Relationships/>",
                                "word/document.xml": b"<document/>"})
    yield "slides.pptx", stored({"[Content_Types].xml": b"<Types/>", "_rels/.rels": b"<Relationships/>",
                                 "ppt/presentation.xml": b"<presentation/>"})
    yield "plain.ar", (b"!<arch>\n" + b"notes.txt/".ljust(16) + b"0".ljust(12) +
                       b"0".ljust(6) * 2 + b"100644".ljust(8) + str(len(paragraph)).encode().ljust(10) +
                       b"\x60\n" + paragraph)
    yield "palette.bin", bytes(range(256)) * 2
    yield "zeros.dat", bytes(2048)
    yield "all-ones.dat", b"\xff" * 2048
    for machine, name in ((183, "aarch64"), (243, "riscv64")):
        data = bytearray(source.elf(True))
        struct.pack_into("<H", data, 18, machine)
        yield name + ".o", bytes(data)
    mach = bytearray(source.mach_data(True))
    struct.pack_into("<II", mach, 4, 0x100000C, 0)
    yield "arm64-mac.o", bytes(mach)
    yield "misc.log", b"[info] open 04:32\n[info] closed 04:33\n"
    yield "made-up.bin", b"ABC\x00\xffabcdef\x00\x00\x22\xcc" * 8
    yield "u32.txt", b"\xff\xfe\x00\x00" + text.encode("utf-32le")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("list", "compare", "verify", "record"))
    parser.add_argument("--exe", type=Path, default=source.RUST / "binaryfacet-cli.exe")
    parser.add_argument("--case", action="append", metavar="FILENAME", help="Repeatable exact fixture name")
    parser.add_argument("--jobs", type=int, default=2, choices=range(1, 5))
    parser.add_argument("--timeout", type=int, default=90, help="Seconds per command")
    args = parser.parse_args()
    files = dict(holdout())
    cases = {"json/" + name: [*contract.DATABASE_ARGS, "--json", name] for name in files}
    if args.action == "list":
        for name, contents in files.items():
            print(name, len(contents), source.sha(contents))
        return 0
    if os.name != "nt":
        parser.error("Use Windows to compare Windows 4.1.0 CLI bytes")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    source.verify_source(source.SOURCE)
    if args.action == "record":
        if args.case:
            parser.error("Partial reference captures are not supported")
        return contract.record(files, cases, args.timeout, args.jobs, baseline_path=BASELINE)
    args.group = []
    args.case = ["json/" + name for name in (args.case or [])]
    return contract.compare(files, cases, args, baseline_path=BASELINE,
                            golden_digest=GOLDEN_DIGEST, output_tag="holdout")


GOLDEN_DIGEST = "bc756ecfc05e98486ab4f77e29525dc83903229607ce5d5e6bb3f031dbc21c71"


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        print(f"holdout: {exc}", file=sys.stderr)
        sys.exit(2)
