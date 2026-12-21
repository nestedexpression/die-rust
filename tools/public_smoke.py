#!/usr/bin/env python3
"""Verify the public CLI from an unrelated working directory. Fixtures are data only."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def verify(exe):
    env = os.environ.copy()
    env["BINARYFACET_DATA"] = str(ROOT)
    with tempfile.TemporaryDirectory(prefix="binaryfacet-public-") as directory:
        root = Path(directory)
        sample = root / "data.bin"
        # Empty WebAssembly container: magic + version; no executable sections.
        sample.write_bytes(b"\x00asm\x01\x00\x00\x00")
        def run(*args):
            result = subprocess.run([str(exe), *map(str, args)], check=True,
                                    cwd=root, env=env, capture_output=True,
                                    text=True, encoding="utf-8", timeout=90)
            return result.stdout
        assert "16 YARA rules compiled" in run("--check-yara")
        report = json.loads(run("--native-json", "--no-signatures", "--no-analysis", "--", sample))
        assert not report["warnings"], report["warnings"]
        assert [x["id"] for x in report["yara"]] == ["Format_WebAssembly"], report["yara"]
        custom = root / "rules"
        custom.mkdir()
        (custom / "only.yar").write_text(
            "rule LocalSmoke { condition: uint32(0) == 0x6d736100 }\n", encoding="ascii")
        report = json.loads(run("--native-json", "--no-signatures", "--no-analysis",
                                "--yara-rules", custom, "--", sample))
        assert not report["warnings"], report["warnings"]
        assert [x["id"] for x in report["yara"]] == ["LocalSmoke"], report["yara"]
        report = json.loads(run("--native-json", "--no-yara", "--no-analysis", "--", sample))
        assert not report["warnings"], report["warnings"]
        assert report["signature_diagnostics"]["attempted"] > 0, report["signature_diagnostics"]
    print("Public CLI: starter YARA, local custom rule, and local DiE database verified.")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("executable", type=Path)
    verify(p.parse_args().executable.resolve(strict=True))
