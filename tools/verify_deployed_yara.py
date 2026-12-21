"""Verify the shipped Rust-only YARA dialog mode in a clean deployment tree."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    exe = Path(sys.argv[1]).resolve() if len(sys.argv)>1 else ROOT / "target/debug/binaryfacet.exe"
    assert exe.is_file(), exe
    spec = importlib.util.spec_from_file_location("parity_fixture", ROOT / "tools/parity.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    fixture = m.pe(False)
    parent = ROOT / "tools/results"
    parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rust-yara-deployment-", dir=parent) as work:
        work = Path(work).resolve()
        assert work.parent == parent.resolve()
        launched = work / "binaryfacet-cli.exe"
        shutil.copyfile(exe, launched)
        for directory in ("yara_rules_4.1.0", "yara_rules"):
            dest = work / directory
            dest.mkdir()
            source = ROOT / directory
            for file in source.iterdir():
                if file.is_file() and not file.is_symlink() and (file.suffix.lower() in (".yar", ".yara") or file.name=="info.ini"):
                    shutil.copyfile(file, dest / file.name)
        sample = work / "pe32.bin"
        sample.write_bytes(fixture)
        env = os.environ.copy()
        env["BINARYFACET_DATA"] = str(work)
        def run(*extra):
            result = subprocess.run(
                [str(launched), "--native-json", "--yara-dialog", "--no-signatures", "--no-analysis", *extra, str(sample)],
                cwd=work, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=100,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            assert result.returncode==0, (result.returncode, result.stderr)
            return json.loads(result.stdout)
        stock = run()
        supplied = run("--yara-rules", str(work / "yara_rules"))
        errors = [d for d in stock["yara_diagnostics"] if d["is_error"]]
        assert [d["line"] for d in errors] == [182,367,367], errors
        assert stock["yara_rule_count"] == 2426, stock["yara_rule_count"]
        assert supplied["yara_rule_count"] == 10045, supplied["yara_rule_count"]
        assert not any(d["is_error"] for d in supplied["yara_diagnostics"])
        assert len(stock["yara"]) == 5 and len(supplied["yara"]) == 7
        subgroup = [row["id"] for row in supplied["yara"] if row["namespace"] == "packer_compiler_signatures"]
        assert subgroup == [row["id"] for row in stock["yara"]]
        assert {p.name for p in work.iterdir()} == {"binaryfacet-cli.exe","yara_rules_4.1.0","yara_rules","pe32.bin"}
        print("Stock: 2,426 slots, three compiler errors, five matches. Supplied: 10,045 rules, no errors, seven matches.")
        print("Verified without reference executables or test reports in runtime tree; SHA-256",hashlib.sha256(launched.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()