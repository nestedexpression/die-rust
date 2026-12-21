#!/usr/bin/env python3
"""Check case-sensitive README asset and report links in a checkout or source ZIP."""
from __future__ import annotations

import argparse
from pathlib import Path, PurePosixPath
import re
import stat
from tempfile import TemporaryDirectory
from urllib.parse import unquote, urlsplit
from zipfile import ZipFile

LINKS = re.compile(r'''(?:\]\(([^ )]+)(?: +"[^"]*")?\)|(?:src|href)="([^"]+)")''')
HEADINGS = re.compile(r"^#{1,6}\s+(.+)$", re.M)


def exact(root, parent, relative):
    current = parent
    for part in PurePosixPath(relative).parts:
        if part in ("", "."):
            continue
        if part == "..":
            if current == root:
                raise ValueError(f"Link leaves source root: {relative}")
            current = current.parent
        else:
            found = next((p for p in current.iterdir() if p.name == part), None)
            if found is None:
                raise ValueError(f"Missing case-correct path {relative} in {parent.name}")
            current = found
    return current


def validate(root, report):
    docs = ["README.md", "docs/BENCHMARKS.md"] if report else ["README.md"]
    local = set()
    for name in docs:
        p = exact(root, root, name)
        text = p.read_text(encoding="utf-8-sig")
        if "{{" in text or "\x00" in text:
            raise ValueError(f"Unfinished Markdown: {name}")
        anchors = {re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in HEADINGS.findall(text)}
        for match in LINKS.finditer(text):
            raw = match.group(1) or match.group(2)
            url = urlsplit(raw)
            if url.scheme or url.netloc:
                continue
            if not url.path:
                if url.fragment and name=="README.md" and url.fragment not in anchors:
                    raise ValueError(f"Unknown README anchor: {raw}")
                continue
            dest = exact(root, p.parent, unquote(url.path))
            if not dest.is_file():
                raise ValueError(f"Link is not a file: {raw}")
            local.add(dest.relative_to(root).as_posix())
    for name in ("inspect.gif", "analyze.gif"):
        p=root/"assets"/name
        if p.read_bytes()[:6] not in (b"GIF87a", b"GIF89a"):
            raise ValueError(f"Not a GIF: {name}")
    essentials={"assets/banner.svg","assets/benchmark.svg","assets/inspect.gif","assets/analyze.gif",
                "docs/BENCHMARKS.md","docs/COMPATIBILITY.md","docs/RULES.md"}
    if not essentials <= local:
        raise ValueError(f"Missing public README links: {essentials-local}")
    print(f"{len(local)} case-correct local links; README demos and benchmark evidence present.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root_or_zip",type=Path)
    parser.add_argument("--readme-only",action="store_true")
    args = parser.parse_args()
    if args.root_or_zip.is_dir():
        validate(args.root_or_zip.resolve(), not args.readme_only)
        return
    with ZipFile(args.root_or_zip) as z, TemporaryDirectory(prefix="binaryfacet-readme-") as directory:
        infos = z.infolist()
        if sum(o.file_size for o in infos) > 32*1024*1024:
            raise ValueError("Unexpected source archive size")
        for item in infos:
            p = PurePosixPath(item.filename)
            if (not p.parts or p.parts[0] != "binaryfacet" or ".." in p.parts or "\\" in item.filename
                    or stat.S_ISLNK(item.external_attr >> 16)):
                raise ValueError(f"Unexpected source archive member: {item.filename}")
        z.extractall(directory)
        validate(Path(directory)/"binaryfacet", not args.readme_only)


if __name__ == "__main__":
    main()
