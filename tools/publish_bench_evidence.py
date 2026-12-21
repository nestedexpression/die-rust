#!/usr/bin/env python3
"""Make a sample-level public benchmark record without host paths or raw streams."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re

OMIT_KEYS = {
    "cwd", "hostname", "computername", "username", "user_profile", "environment",
    "stdout", "stderr", "preview", "stdout_excerpt", "stderr_excerpt",
    "exe_path", "reference_zip_path", "fixture_path", "database_path",
}
LOCAL = re.compile(r"(?i)(?:[A-Z]:[\\/]|/(?:home|Users|tmp|workspace)/)")


def public(value):
    if isinstance(value, dict):
        return {key: public(item) for key, item in value.items()
                if key.lower() not in OMIT_KEYS and not LOCAL.search(key)}
    if isinstance(value, list):
        return [public(item) for item in value]
    if isinstance(value, str) and LOCAL.search(value):
        return "<local path omitted>"
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    data = public(json.loads(args.input.read_bytes()))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False)
                           + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
