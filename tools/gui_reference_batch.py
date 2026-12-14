#!/usr/bin/env python3
"""Replay safe, fixed Qt window probes using a single temporary reference install.

Each process and its test document are new; the verified app files are shared.
Only the portable settings in the temporary reference are reset between runs.
No global keyboard input and no activation of the private desktop.
"""
from pathlib import Path
import argparse
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gui_capture as native  # noqa: E402

NFD = ["scan:0:369:154:0.5", "nfd:0:88:58:0.5", "result:0:763:458:0.8"]
MENU = {
    "disasm": ["advance:0:837:78:0.4", "disasm:0:534:134:1.2"],
    "flags": ["flags:0:221:445:0.5"],
    "database": ["database:0:382:443:0.5"],
    "include": ["include:0:542:445:0.5"],
    "exclude": ["exclude:0:699:445:0.5"],
    "filetype": ["filetype:0:109:96:0.5"],
    "filemenu": ["filemenu:0:21:42:0.5"],
}
EXTENDED = ["elfcomment", "jpeg", "json", "bmp", "gz", "jar", "rtf", "wav", "pe64"]
PRIMARY = ["pe32", "elf64", "zip", "pdf", "png", "gif", "macho", "java", "text"]


def run_cases(cases):
    desktop, desk = native.new_desktop()
    with tempfile.TemporaryDirectory(prefix="die-ref-", dir=native.source.HERE) as temp:
        stage = Path(temp) / "app"
        stage.mkdir()
        native.install_reference(stage, False)
        ini = stage / "die.ini"
        if ini.exists():
            raise ValueError("Expected no preconfigured user settings")
        for fixture, label, steps in cases:
            if ini.exists():
                if ini.is_symlink() or not ini.is_file() or ini.parent != stage:
                    raise ValueError("Invalid temporary settings path")
                # The only file touched is the previous temporary process's own
                # generated settings. Neither project nor real user settings.
                ini.write_bytes(b"")
            args = ["reference", fixture, "--wait", "1.5", "--ready-timeout", "45", "--run-label", label]
            for step in steps:
                args.extend(["--step", step])
            if native.main(args, prepared=(desktop, desk, stage)):
                raise RuntimeError(f"{fixture}/{label}: capture failed")
    native.close_desktop(desk)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("suite", choices=["extended", "primary", "menus", "panels", "extra", "mobile"])
    args = parser.parse_args()
    if args.suite in ("extended", "primary"):
        cases = [(name, "nfd", NFD) for name in (EXTENDED if args.suite == "extended" else PRIMARY)]
    elif args.suite == "mobile":
        cases = [(name, "nfd", NFD) for name in ("dex", "apk")]
    elif args.suite == "panels":
        cases = [("empty", "complete", ["options:0:888:420:0.75"] +
                  [f"{name}:0:40:{20+index*15}:0.45" for index, name in enumerate(
                      ("appearance", "file", "fonts", "features", "scan", "signatures",
                       "hex", "disasm", "online", "info"))])]
    elif args.suite == "extra":
        cases = [("pe32", k, v) for k, v in MENU.items()] + [(name, "nfd", NFD) for name in EXTENDED]
    else:
        cases = [("pe32", k, v) for k, v in MENU.items()]
    run_cases(cases)


if __name__ == "__main__":
    main()
