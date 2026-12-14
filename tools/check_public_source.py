#!/usr/bin/env python3
"""Verify the publication tree without invoking any scanner or updating rules."""
from pathlib import Path
import hashlib
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]
RULE_DIGEST = "111e3f5b45fdd0cd27b7ed19a0214fd7029ca844449194bca4f736de93e4db3d"
FORBIDDEN_PATHS = set(("yara_rules", "yara_rules_4.1.0", "yara-snapshots", "yara-ref",
                       "yara-4.1.0", "peid_rules", "dbs_min", "reference", "target", "results"))
FORBIDDEN_EXTENSIONS = set((".exe", ".dll", ".pdb", ".msi", ".com", ".zip", ".rar",
                            ".7z", ".pem", ".key", ".sqlite", ".sqlite3", ".log"))
SECRET = re.compile(rb"(?i)(?:[a-z]:\\{1,2}users\\{1,2}[^\\\s]{1,60}\\{1,2}(?:Desktop|Downloads|Documents)\\|/home/[^/\s]{1,60}/(?:Desktop|Downloads|Documents)/|-----BEGIN (?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----|github_pat_[A-Za-z0-9_]{40,}|gh[pousr]_[A-Za-z0-9]{36,}|AKIA[A-Z0-9]{16})")


def main():
    files = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).split(b"\0")
    db_hashes = []
    folded = set()
    for entry in filter(None, files):
        path = Path(entry.decode("utf-8"))
        relative = path.as_posix()
        if relative.casefold() in folded or path.is_absolute() or ".." in path.parts:
            raise SystemExit(f"Duplicate or invalid path: {relative}")
        folded.add(relative.casefold())
        if (set(path.parts) & FORBIDDEN_PATHS or any(x.startswith(".env") for x in path.parts)
                or path.suffix.lower() in FORBIDDEN_EXTENSIONS):
            raise SystemExit(f"Unexpected public artifact: {relative}")
        p = ROOT/path
        if p.is_symlink() or not p.is_file():
            raise SystemExit(f"Not a regular source file: {relative}")
        payload = p.read_bytes()
        if path.name != Path(__file__).name and SECRET.search(payload):
            raise SystemExit(f"Possible private material: {relative}")
        if path.parts[0] == "db":
            db_hashes.append((Path(*path.parts[1:]).as_posix(), hashlib.sha256(payload).hexdigest()))
    digest = hashlib.sha256("".join(f"{h}  {p}\n" for p, h in sorted(db_hashes)).encode()).hexdigest()
    if digest != RULE_DIGEST:
        raise SystemExit(f"Public DB checksum mismatch: {digest}")
    print(f"Checked {len(folded)} source entries; {len(db_hashes)} curated DB files; sha256 {digest}.")


if __name__ == "__main__":
    main()
