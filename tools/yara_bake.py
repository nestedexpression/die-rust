#!/usr/bin/env python3
"""Regenerate the two embedded YARA-X snapshots on Windows x64, offline.

This command is not part of a scan or an ordinary application build. It
compiles only the two exact sets identified by yara-window-baseline.json.
Never substitute user-writable disk caches or arbitrary serialized rules.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DEST = HERE / "yara-snapshots"


def verify(bootstrap):
    if "native-code-serialization" not in (ROOT / "Cargo.toml").read_text(encoding="utf-8"):
        raise ValueError("The pinned YARA-X serialization feature is missing")
    sources = json.loads((HERE / "yara-window-baseline.json").read_bytes())["profiles"]
    for key, name in (("stock", "yara_rules_4.1.0"), ("supplied", "yara_rules")):
        files = (ROOT / name).glob("*.yar")
        digests = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
        if digests != sources[key]["sources"]:
            raise ValueError("Refusing to bake noncanonical files: " + name)
    if DEST.is_symlink() or getattr(DEST, "is_junction", lambda: False)():
        raise ValueError("Unexpected redirected output")
    if bootstrap:
        DEST.mkdir(exist_ok=True)
    for name in ("stock.deflate", "supplied.deflate", "index.json"):
        out = DEST / name
        if out.is_symlink() or (out.exists() and not out.is_file()):
            raise ValueError("Unexpected redirected output: " + name)
        if not out.exists() and bootstrap:
            # Bootstrap a clean clone without prebuilt artifacts. An empty
            # index never authorizes deserialization; normal source mode runs.
            out.write_bytes(b"{}" if name.endswith(".json") else b"")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Validate existing snapshots only")
    mode.add_argument("--verify-exe", type=Path, nargs="+", metavar="FILE",
                      help="Check release image packaging without executing or rebuilding anything")
    args = parser.parse_args()
    if not args.verify_exe and (os.name != "nt" or platform.machine().lower() not in ("amd64", "x86_64")):
        raise ValueError("Regenerate on a Windows x64 builder")
    verify(not args.check and not args.verify_exe)
    cargo = ["cargo", "test", "--offline", "--locked", "--all-features", "--lib", "-j", "2"]
    private = dict(os.environ, STRATA_LOCAL_YARA="1")
    if not args.check and not args.verify_exe:
        env = dict(private, STRATA_BAKE_VERIFIED_YARA="1")
        subprocess.run(cargo + ["yara::tests::bake_verified_profiles", "--",
                                "--ignored", "--exact", "--nocapture"],
                       cwd=ROOT, env=env, check=True, timeout=900)
    index = json.loads((DEST / "index.json").read_bytes())
    for key in ("stock", "supplied"):
        data = (DEST / (key + ".deflate")).read_bytes()
        if hashlib.sha256(data).hexdigest() != index[key]["package_sha256"]:
            raise ValueError("Snapshot package digest mismatch")
    if args.verify_exe:
        packages = {key: (DEST / (key + ".deflate")).read_bytes() for key in ("stock", "supplied")}
        for path in args.verify_exe:
            if not path.is_file() or path.stat().st_size > 512 * 1024 * 1024:
                raise ValueError(f"Not a local application build: {path}")
            image = path.read_bytes()
            for key, blob in packages.items():
                if not blob or blob not in image:
                    raise ValueError(f"{path}: missing verified {key} image; rebuild after baking")
            print(f"{path}: both verified YARA packages present ({len(image)} bytes)")
        return
    subprocess.run(cargo + ["yara::tests::embedded_profiles_validate_and_reject_edits",
                            "--", "--exact", "--nocapture"], cwd=ROOT, env=private, check=True, timeout=900)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        print("YARA snapshot check failed:", error, file=sys.stderr)
        sys.exit(2)
